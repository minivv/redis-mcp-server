#!/usr/bin/env node

import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
  ErrorCode,
  McpError,
} from "@modelcontextprotocol/sdk/types.js";
import { createRequire } from "node:module";
import express from "express";
import { randomUUID, createCipheriv, createDecipheriv, randomBytes } from "crypto";
import { readFileSync, writeFileSync, existsSync, mkdirSync, renameSync } from "fs";
import { join } from "path";
import { homedir } from "os";
import { exec } from "child_process";

const require = createRequire(import.meta.url);
const Redis = require("ioredis");

// ==================== Types ====================

type DbEnv = "test" | "prod";
type Operation = "write" | "delete" | "admin" | "dangerous";
type PermissionTemplate = Record<Operation, boolean>;
type PermissionsConfig = Record<DbEnv, PermissionTemplate>;

interface RedisConnectionConfig {
  name: string;
  host: string;
  port: number;
  password?: string;
  db?: number;
  username?: string;
  tls?: boolean;
  env?: DbEnv;
}

interface ConfigData {
  activeConnection: string | null;
  connections: RedisConnectionConfig[];
}

interface CommandKind {
  /** 原始命令名（大写） */
  name: string;
  /** 完整 argv，用于下发 */
  argv: string[];
  /** 是否为只读命令 */
  read: boolean;
  /** 非只读命令所属的操作类别 */
  op: Operation | null;
  /** 明确拒绝的原因（连接状态破坏类命令） */
  denied?: string;
}

// ==================== Constants ====================

const CONFIG_DIR = join(homedir(), ".redis-mcp");
const CONFIG_FILE = join(CONFIG_DIR, "connections.json");
const PERMISSIONS_FILE = join(CONFIG_DIR, "permissions.json");
const KEY_FILE = join(CONFIG_DIR, ".key");

const ENV_LABEL: Record<DbEnv, string> = { test: "测试库", prod: "正式库" };

const OPERATION_LABEL: Record<Operation, string> = {
  write: "写入（SET / HSET / LPUSH / ZADD / RENAME 等）",
  delete: "删除（DEL / UNLINK / EXPIRE / LPOP / ZREM 等）",
  admin: "管理（CONFIG / CLIENT KILL / CLUSTER / SAVE 等）",
  dangerous: "高危（FLUSHALL / FLUSHDB / SHUTDOWN / EVAL / SCRIPT）",
};

const DEFAULT_PERMISSIONS: PermissionsConfig = {
  test: { write: true, delete: true, admin: true, dangerous: false },
  prod: { write: false, delete: false, admin: false, dangerous: false },
};

const DEFAULT_MAX_ITEMS = 200;
const MAX_ITEMS_LIMIT = 2000;

/** 明确只读的命令（多词命令见 READ_ONLY_SUBCOMMANDS） */
const READ_ONLY_CMDS = new Set([
  "GET", "MGET", "STRLEN", "GETRANGE", "SUBSTR", "TYPE", "TTL", "PTTL", "EXISTS",
  "EXPIRETIME", "PEXPIRETIME", "DBSIZE", "INFO", "TIME", "PING", "ECHO", "LASTSAVE",
  "RANDOMKEY", "SCAN", "HSCAN", "SSCAN", "ZSCAN", "HGET", "HMGET", "HGETALL", "HKEYS",
  "HVALS", "HLEN", "HEXISTS", "HRANDFIELD", "LINDEX", "LLEN", "LRANGE", "LPOS",
  "SMEMBERS", "SISMEMBER", "SMISMEMBER", "SCARD", "SRANDMEMBER", "ZCARD", "ZCOUNT",
  "ZSCORE", "ZMSCORE", "ZRANGE", "ZRANGEBYSCORE", "ZRANGEBYLEX", "ZREVRANGE",
  "ZREVRANGEBYSCORE", "ZREVRANGEBYLEX", "ZRANK", "ZREVRANK", "ZLEXCOUNT",
  "ZRANDMEMBER", "ZDIFF", "ZINTER", "ZUNION", "ZINTERCARD", "XRANGE", "XREVRANGE",
  "XLEN", "GEOPOS", "GEODIST", "GEOHASH", "GEOSEARCH", "PFCOUNT", "GETBIT", "BITCOUNT",
  "BITPOS", "BITFIELD_RO", "SORT_RO", "DUMP", "LOLWUT",
]);

/** 多词命令：只有列出的子命令是只读的，其余按管理类处理 */
const READ_ONLY_SUBCOMMANDS = new Map<string, Set<string>>([
  ["OBJECT", new Set(["ENCODING", "FREQ", "IDLETIME", "REFCOUNT", "HELP"])],
  ["MEMORY", new Set(["USAGE", "STATS", "DOCTOR", "HELP"])],
  ["CLIENT", new Set(["LIST", "INFO", "GETNAME", "ID", "HELP"])],
  ["COMMAND", new Set(["COUNT", "DOCS", "GETKEYS", "GETKEYSANDFLAGS", "INFO", "LIST", "HELP"])],
  ["XINFO", new Set(["STREAM", "GROUPS", "CONSUMERS", "HELP"])],
  ["SLOWLOG", new Set(["GET", "LEN", "HELP"])],
  ["LATENCY", new Set(["LATEST", "HISTORY", "DOCTOR", "HELP"])],
]);

/** 删除类：会移除数据或让数据过期 */
const DELETE_CMDS = new Set([
  "DEL", "UNLINK", "HDEL", "LREM", "LPOP", "RPOP", "LTRIM", "SREM", "SPOP", "ZREM",
  "ZREMRANGEBYRANK", "ZREMRANGEBYSCORE", "ZREMRANGEBYLEX", "ZPOPMIN", "ZPOPMAX",
  "XDEL", "XTRIM", "GETDEL", "EXPIRE", "PEXPIRE", "EXPIREAT", "PEXPIREAT", "PERSIST",
]);

/** 管理类：改配置、动连接、动复制、落盘 */
const ADMIN_CMDS = new Set([
  "CONFIG", "CLIENT", "CLUSTER", "ACL", "REPLICAOF", "SLAVEOF", "FAILOVER", "SAVE",
  "BGSAVE", "BGREWRITEAOF", "MODULE", "LATENCY", "SLOWLOG", "PSYNC", "SYNC", "REPLCONF",
]);

/** 高危：清库、关机、脚本执行、跨实例搬迁 */
const DANGEROUS_CMDS = new Set([
  "FLUSHALL", "FLUSHDB", "SHUTDOWN", "EVAL", "EVALSHA", "EVAL_RO", "EVALSHA_RO",
  "FCALL", "FCALL_RO", "FUNCTION", "SCRIPT", "DEBUG", "SWAPDB", "MIGRATE", "RESTORE",
]);

/** 永远拒绝：会让 ioredis 连接进入异常状态，或直接阻塞实例 */
const DENIED_CMDS = new Map<string, string>([
  ["KEYS", "KEYS 会阻塞 Redis 主线程，请改用 redis_query 执行 SCAN 游标遍历。"],
  ["SUBSCRIBE", "订阅会让连接进入订阅模式，之后的普通命令都会失败。"],
  ["PSUBSCRIBE", "订阅会让连接进入订阅模式，之后的普通命令都会失败。"],
  ["SSUBSCRIBE", "订阅会让连接进入订阅模式，之后的普通命令都会失败。"],
  ["UNSUBSCRIBE", "订阅会让连接进入订阅模式，之后的普通命令都会失败。"],
  ["PUNSUBSCRIBE", "订阅会让连接进入订阅模式，之后的普通命令都会失败。"],
  ["MULTI", "事务会改变连接状态，请把多条命令合并成一次调用。"],
  ["EXEC", "事务会改变连接状态，请把多条命令合并成一次调用。"],
  ["DISCARD", "事务会改变连接状态，请把多条命令合并成一次调用。"],
  ["WATCH", "事务会改变连接状态，请把多条命令合并成一次调用。"],
  ["UNWATCH", "事务会改变连接状态，请把多条命令合并成一次调用。"],
  ["MONITOR", "MONITOR 会独占连接并持续输出，不适合在工具调用中使用。"],
  ["HELLO", "HELLO 会切换连接协议，请用连接配置里的选项代替。"],
  ["RESET", "RESET 会重置连接状态，请用 redis_context 切换。"],
  ["AUTH", "认证请在连接配置里填写，不要通过命令下发。"],
]);

// ==================== Helpers ====================

function ensureConfigDir() {
  if (!existsSync(CONFIG_DIR)) {
    mkdirSync(CONFIG_DIR, { recursive: true, mode: 0o700 });
  }
}

function getEncryptionKey(): string {
  ensureConfigDir();
  if (existsSync(KEY_FILE)) {
    return readFileSync(KEY_FILE, "utf-8").trim();
  }
  const key = randomBytes(32).toString("hex");
  writeFileSync(KEY_FILE, key, { mode: 0o600 });
  return key;
}

function encryptPassword(password: string): string {
  const key = Buffer.from(getEncryptionKey(), "hex");
  const iv = randomBytes(16);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  let encrypted = cipher.update(password, "utf8", "hex");
  encrypted += cipher.final("hex");
  const authTag = cipher.getAuthTag().toString("hex");
  return `${iv.toString("hex")}:${authTag}:${encrypted}`;
}

function decryptPassword(encrypted: string): string {
  try {
    const key = Buffer.from(getEncryptionKey(), "hex");
    const [ivHex, authTagHex, encryptedData] = encrypted.split(":");
    if (!ivHex || !authTagHex || !encryptedData) return encrypted;
    const iv = Buffer.from(ivHex, "hex");
    const authTag = Buffer.from(authTagHex, "hex");
    const decipher = createDecipheriv("aes-256-gcm", key, iv);
    decipher.setAuthTag(authTag);
    let decrypted = decipher.update(encryptedData, "hex", "utf8");
    decrypted += decipher.final("utf8");
    return decrypted;
  } catch {
    return encrypted;
  }
}

/** 原子写：先写临时文件再 rename，避免进程中断留下半截 JSON */
function writeFileAtomic(file: string, content: string) {
  ensureConfigDir();
  const tmp = `${file}.tmp-${process.pid}`;
  writeFileSync(tmp, content, { mode: 0o600 });
  renameSync(tmp, file);
}

function loadConfig(): ConfigData {
  ensureConfigDir();
  if (existsSync(CONFIG_FILE)) {
    try {
      const data = JSON.parse(readFileSync(CONFIG_FILE, "utf-8"));
      return {
        activeConnection: data.activeConnection || null,
        connections: (data.connections || []).map((conn: RedisConnectionConfig) => ({
          ...conn,
          env: normalizeEnv(conn.env),
        })),
      };
    } catch (err) {
      console.error("[config] connections.json 解析失败，本次按空配置运行：", (err as Error).message);
      return { activeConnection: null, connections: [] };
    }
  }
  return { activeConnection: null, connections: [] };
}

function saveConfig(config: ConfigData) {
  writeFileAtomic(CONFIG_FILE, JSON.stringify(config, null, 2));
}

function normalizeEnv(env: unknown): DbEnv {
  return env === "test" ? "test" : "prod";
}

function normalizeTemplate(raw: any, defaults: PermissionTemplate): PermissionTemplate {
  const result: PermissionTemplate = { ...defaults };
  if (raw && typeof raw === "object") {
    for (const op of Object.keys(defaults) as Operation[]) {
      if (typeof raw[op] === "boolean") result[op] = raw[op];
    }
  }
  return result;
}

function loadPermissions(): PermissionsConfig {
  ensureConfigDir();
  if (existsSync(PERMISSIONS_FILE)) {
    try {
      const data = JSON.parse(readFileSync(PERMISSIONS_FILE, "utf-8"));
      return {
        test: normalizeTemplate(data.test, DEFAULT_PERMISSIONS.test),
        prod: normalizeTemplate(data.prod, DEFAULT_PERMISSIONS.prod),
      };
    } catch (err) {
      console.error("[config] permissions.json 解析失败，使用默认模板：", (err as Error).message);
    }
  }
  return {
    test: { ...DEFAULT_PERMISSIONS.test },
    prod: { ...DEFAULT_PERMISSIONS.prod },
  };
}

function savePermissions(config: PermissionsConfig) {
  writeFileAtomic(PERMISSIONS_FILE, JSON.stringify(config, null, 2));
}

function getPermissionTemplate(env: DbEnv): PermissionTemplate {
  return loadPermissions()[env] || { ...DEFAULT_PERMISSIONS.prod };
}

function getCurrentConnection(): RedisConnectionConfig {
  const config = loadConfig();
  if (config.activeConnection) {
    const conn = config.connections.find((c) => c.name === config.activeConnection);
    if (conn) return conn;
  }
  return {
    name: config.connections[0]?.name || "env",
    host: process.env.REDIS_HOST || "localhost",
    port: parseInt(process.env.REDIS_PORT || "6379"),
    password: process.env.REDIS_PASSWORD || undefined,
    db: parseInt(process.env.REDIS_DB || "0"),
    username: process.env.REDIS_USERNAME || undefined,
    tls: process.env.REDIS_TLS === "true",
    env: normalizeEnv(process.env.REDIS_ENV),
  };
}

function describeError(err: any): string {
  if (!err) return "未知错误";
  if (typeof err === "string") return err;
  const parts: string[] = [];
  let current = err;
  while (current) {
    const message = typeof current.message === "string" ? current.message.trim() : "";
    const code = current.code ? String(current.code) : "";
    const piece = message || code;
    if (piece && !parts.includes(piece)) parts.push(piece);
    current = Array.isArray(current.errors) && current.errors.length ? current.errors[0] : null;
  }
  return parts.join(" / ") || "未知错误";
}

/** 按 Redis 命令行语义切分 argv；支持单引号、双引号与反斜杠转义 */
function parseCommand(command: string): string[] {
  const parts: string[] = [];
  let current = "";
  let quote = "";
  let escaped = false;
  let hasToken = false;
  for (const char of command) {
    if (escaped) {
      current += char;
      escaped = false;
      hasToken = true;
      continue;
    }
    if (char === "\\" && quote !== "'") {
      escaped = true;
      continue;
    }
    if (quote) {
      if (char === quote) quote = "";
      else current += char;
      hasToken = true;
      continue;
    }
    if (char === '"' || char === "'") {
      quote = char;
      hasToken = true;
      continue;
    }
    if (char === " " || char === "\t" || char === "\n" || char === "\r") {
      if (hasToken) {
        parts.push(current);
        current = "";
        hasToken = false;
      }
      continue;
    }
    current += char;
    hasToken = true;
  }
  if (escaped) current += "\\";
  if (hasToken) parts.push(current);
  return parts;
}

/** 先按 argv[0] 分类，多词命令再看 argv[1] */
function classifyCommand(argv: string[]): CommandKind {
  const name = (argv[0] || "").toUpperCase();
  if (!name) throw new Error("命令为空");
  const sub = (argv[1] || "").toUpperCase();

  const denied = DENIED_CMDS.get(name);
  if (denied) {
    return { name, argv, read: false, op: null, denied };
  }

  const subAllow = READ_ONLY_SUBCOMMANDS.get(name);
  if (subAllow) {
    if (subAllow.has(sub)) return { name, argv, read: true, op: null };
    return { name, argv, read: false, op: "admin" };
  }

  if (DANGEROUS_CMDS.has(name)) return { name, argv, read: false, op: "dangerous" };
  if (ADMIN_CMDS.has(name)) return { name, argv, read: false, op: "admin" };
  if (DELETE_CMDS.has(name)) return { name, argv, read: false, op: "delete" };
  if (READ_ONLY_CMDS.has(name)) return { name, argv, read: true, op: null };

  // 未收录的命令按写入处理：模块命令绝大多数是写，真正的危险命令上面已显式列出
  return { name, argv, read: false, op: "write" };
}

function normalizeLimit(value: unknown): number {
  const parsed = typeof value === "number" ? value : parseInt(String(value ?? ""), 10);
  if (!Number.isFinite(parsed) || parsed <= 0) return DEFAULT_MAX_ITEMS;
  return Math.min(Math.floor(parsed), MAX_ITEMS_LIMIT);
}

/** 结果截断：数组按条目数，其他类型原样返回 */
function limitResult(value: any, limit: number): { value: any; count: number | null; truncated: boolean } {
  if (Array.isArray(value)) {
    const count = value.length;
    if (count > limit) {
      return { value: value.slice(0, limit).map((item) => formatResult(item)), count, truncated: true };
    }
    return { value: value.map((item) => formatResult(item)), count, truncated: false };
  }
  return { value: formatResult(value), count: null, truncated: false };
}

function formatResult(result: any): any {
  if (result === null || result === undefined) return null;
  if (Buffer.isBuffer(result)) return result.toString();
  if (Array.isArray(result)) return result.map((item) => formatResult(item));
  if (typeof result === "object") {
    const formatted: Record<string, any> = {};
    for (const [key, item] of Object.entries(result)) formatted[key] = formatResult(item);
    return formatted;
  }
  return result;
}

// ==================== Redis Server Class ====================

class RedisServer {
  private server: Server;
  private redis: any = null;
  private activeConfig: RedisConnectionConfig | null = null;
  private currentDb: number = 0;
  private poolSignature: string = "";
  private initPromise: Promise<void> | null = null;

  constructor() {
    this.server = new Server(
      { name: "redis-mcp-server", version: "2.0.0" },
      { capabilities: { tools: {} } }
    );
    this.setupToolHandlers();
    this.server.onerror = (error) => console.error("[MCP Error]", error);
    this.initPromise = this.ensureActiveConnection().catch((err) => {
      console.error("[init] 初始连接失败：", describeError(err));
    });
    const shutdown = async () => {
      try {
        await this.redis?.quit();
      } catch {
        /* ignore */
      }
      try {
        await this.server.close();
      } catch {
        /* ignore */
      }
      process.exit(0);
    };
    process.on("SIGINT", shutdown);
    process.on("SIGTERM", shutdown);
  }

  private connectionSignature(config: RedisConnectionConfig): string {
    return JSON.stringify([
      config.name,
      config.host,
      config.port,
      config.username || "",
      config.password || "",
      config.db ?? 0,
      Boolean(config.tls),
      normalizeEnv(config.env),
    ]);
  }

  /** 每次工具调用前校验：配置文件里的激活连接变了就重连（支持跨进程热切换） */
  private async ensureActiveConnection(): Promise<void> {
    const config = getCurrentConnection();
    const signature = this.connectionSignature(config);
    if (this.redis && signature === this.poolSignature) return;
    await this.connectTo(config);
    this.poolSignature = signature;
  }

  public async reloadActiveConnection(): Promise<void> {
    this.poolSignature = "";
    await this.ensureActiveConnection();
  }

  private async connectTo(config: RedisConnectionConfig): Promise<void> {
    if (this.redis) {
      try {
        this.redis.disconnect();
      } catch {
        /* ignore */
      }
      this.redis = null;
    }
    this.currentDb = config.db || 0;
    const options: any = {
      host: config.host,
      port: config.port,
      db: this.currentDb,
      lazyConnect: true,
      enableOfflineQueue: false,
      maxRetriesPerRequest: 2,
      retryStrategy: (times: number) => (times > 2 ? null : Math.min(times * 200, 1000)),
    };
    if (config.password) options.password = decryptPassword(config.password);
    if (config.username) options.username = config.username;
    if (config.tls) options.tls = {};

    const client = new Redis(options);
    client.on("error", (err: any) => console.error("[Redis]", describeError(err)));
    client.on("end", () => console.error("[Redis] 连接已关闭"));

    try {
      await client.connect();
    } catch (err) {
      try {
        client.disconnect();
      } catch {
        /* ignore */
      }
      throw new Error(`连接「${config.name}」失败：${describeError(err)}`);
    }

    this.redis = client;
    this.activeConfig = config;
    console.error(`[Redis] 已连接 ${config.host}:${config.port}/${this.currentDb}（${config.name}）`);
  }

  private requireConfig(): RedisConnectionConfig {
    if (!this.activeConfig) throw new Error("Redis 尚未连接");
    return this.activeConfig;
  }

  private async requireClient(): Promise<any> {
    await this.ensureActiveConnection();
    if (!this.redis) throw new Error("Redis 尚未连接");
    return this.redis;
  }

  private envSummary() {
    const config = this.requireConfig();
    const env = normalizeEnv(config.env);
    const template = getPermissionTemplate(env);
    const allowedOps = (Object.keys(template) as Operation[]).filter((op) => template[op]);
    return {
      connection: config.name,
      env,
      envLabel: ENV_LABEL[env],
      readOnly: allowedOps.length === 0,
      allowedOps,
    };
  }

  private checkPermission(kind: CommandKind) {
    if (kind.read) return;
    const env = normalizeEnv(this.requireConfig().env);
    const op = kind.op as Operation;
    const template = getPermissionTemplate(env);
    if (template[op]) return;
    throw new Error(
      `${ENV_LABEL[env]}（env=${env}）不允许 ${OPERATION_LABEL[op]} 操作，已拦截命令 "${kind.name}"。` +
        `如需放开，请到 Web UI 的「权限配置」中调整该标识对应的模板。`
    );
  }

  public getToolDefinitions() {
    return [
      {
        name: "redis_query",
        description:
          "执行只读 Redis 命令（GET / HGETALL / LRANGE / SMEMBERS / SCAN / INFO 等）。服务端按命令本身判定是否只读，" +
          "写命令会被拒绝并提示改用 redis_execute。结果按 limit 截断。" +
          "返回包含 connection / env / envLabel / readOnly / allowedOps / count / truncated / result。",
        inputSchema: {
          type: "object",
          properties: {
            command: {
              type: "string",
              description:
                "Redis 命令，如 'GET user:1'、'HGETALL session:abc'、'SCAN 0 MATCH user:* COUNT 100'",
            },
            limit: {
              type: "number",
              description: `返回条目上限，默认 ${DEFAULT_MAX_ITEMS}，最大 ${MAX_ITEMS_LIMIT}`,
            },
          },
          required: ["command"],
        },
      },
      {
        name: "redis_execute",
        description:
          "执行写入 / 删除 / 管理 / 高危命令（SET / HSET / DEL / EXPIRE / CONFIG / FLUSHALL 等）。" +
          "这些命令会按当前连接的环境标识（测试库 / 正式库）对应的权限模板逐类校验，被禁类别在命令下发前就被拦下。" +
          "返回包含 connection / env / envLabel / readOnly / allowedOps / operation / result。",
        inputSchema: {
          type: "object",
          properties: {
            command: {
              type: "string",
              description: "Redis 命令，如 'SET key value EX 60'、'HSET hash f v'、'DEL key1 key2'",
            },
            limit: {
              type: "number",
              description: `返回条目上限，默认 ${DEFAULT_MAX_ITEMS}，最大 ${MAX_ITEMS_LIMIT}`,
            },
          },
          required: ["command"],
        },
      },
      {
        name: "redis_context",
        description:
          "查看或切换上下文。不带参数：返回当前连接、环境标识、库序号、该环境放行的操作类别、已保存连接列表。" +
          "传 database：切换到指定库序号（范围取自实例的 databases 配置）。传 connection：切换到已保存的连接并重新建连。" +
          "切换只会影响当前 MCP 进程，不会改变连接的环境标识。",
        inputSchema: {
          type: "object",
          properties: {
            database: { type: "number", description: "要切换到的库序号，从 0 开始" },
            connection: { type: "string", description: "要切换到的已保存连接名" },
          },
        },
      },
    ];
  }

  private setupToolHandlers() {
    this.server.setRequestHandler(ListToolsRequestSchema, async () => ({
      tools: this.getToolDefinitions(),
    }));

    this.server.setRequestHandler(CallToolRequestSchema, async (request) => {
      const txId = randomUUID();
      const { name, arguments: args } = request.params;
      const preview = args ? JSON.stringify(args).substring(0, 200) : "";
      console.error(`[Tool Call] ${name} (${txId}) ${preview}`);
      try {
        return await this.handleToolCall(name, (args || {}) as Record<string, any>);
      } catch (error: any) {
        if (error instanceof McpError) throw error;
        return this.errorResponse(describeError(error));
      }
    });
  }

  private async handleToolCall(name: string, args: Record<string, any>) {
    await this.ensureActiveConnection();
    switch (name) {
      case "redis_query":
        return await this.handleQuery(args);
      case "redis_execute":
        return await this.handleExecute(args);
      case "redis_context":
        return await this.handleContext(args);
      default:
        throw new McpError(ErrorCode.MethodNotFound, `未知工具：${name}`);
    }
  }

  /** 只读通道 */
  private async handleQuery(args: Record<string, any>) {
    return await this.runCommand(String(args.command || ""), "query", args.limit);
  }

  /** 写通道，受权限模板门控 */
  private async handleExecute(args: Record<string, any>) {
    return await this.runCommand(String(args.command || ""), "execute", args.limit);
  }

  private async runCommand(command: string, channel: "query" | "execute", limitArg?: unknown) {
    const trimmed = command.trim();
    if (!trimmed) throw new Error("command 不能为空");
    const argv = parseCommand(trimmed);
    const kind = classifyCommand(argv);

    if (kind.denied) throw new Error(kind.denied);

    // 先同步激活连接（可能被 Web 控制台或另一个进程改过），再按最新环境判权限
    await this.ensureActiveConnection();

    if (channel === "query") {
      if (!kind.read) {
        throw new Error(
          `「${kind.name}」不是只读命令（归类为 ${OPERATION_LABEL[kind.op as Operation]}）。` +
            `如需执行写操作，请使用 redis_execute。`
        );
      }
    } else {
      this.checkPermission(kind);
    }

    const client = await this.requireClient();
    const limit = normalizeLimit(limitArg);
    const raw = await client.call(...argv);
    const { value, count, truncated } = limitResult(raw, limit);

    return this.successResponse({
      ...this.envSummary(),
      database: this.currentDb,
      command: kind.name,
      operation: kind.read ? null : kind.op,
      count,
      truncated,
      maxItems: limit,
      result: value,
    });
  }

  /** Web 控制台「查询测试」使用：只读命令直接放行，写命令按当前连接的环境权限校验 */
  public async runAdhocCommand(command: string) {
    const lines = String(command || "")
      .split("\n")
      .map((line) => line.trim())
      .filter(Boolean);
    if (!lines.length) throw new Error("command 不能为空");

    await this.ensureActiveConnection();
    const client = await this.requireClient();
    const env = this.envSummary();
    const results = [];

    for (const line of lines) {
      const argv = parseCommand(line);
      const kind = classifyCommand(argv);
      const entry: Record<string, any> = { command: kind.name, raw: line };
      try {
        if (kind.denied) throw new Error(kind.denied);
        if (!kind.read) this.checkPermission(kind);
        const raw = await client.call(...argv);
        const { value, count, truncated } = limitResult(raw, DEFAULT_MAX_ITEMS);
        Object.assign(entry, {
          operation: kind.read ? null : kind.op,
          count,
          truncated,
          result: value,
        });
      } catch (error) {
        entry.error = describeError(error);
      }
      results.push(entry);
    }

    return { ...env, database: this.currentDb, results };
  }

  private async databaseCount(): Promise<number> {
    try {
      const client = await this.requireClient();
      const raw = await client.call("CONFIG", "GET", "databases");
      const total = parseInt(Array.isArray(raw) ? raw[1] : "", 10);
      return Number.isFinite(total) && total > 0 ? total : 16;
    } catch {
      return 16;
    }
  }

  private async handleContext(args: Record<string, any>) {
    let switched: any = null;

    if (typeof args.connection === "string" && args.connection) {
      const config = loadConfig();
      const target = config.connections.find((c) => c.name === args.connection);
      if (!target) {
        const available = config.connections.map((c) => c.name).join(", ") || "（无已保存连接）";
        throw new Error(`找不到连接「${args.connection}」。可用连接：${available}`);
      }
      config.activeConnection = target.name;
      saveConfig(config);
      await this.reloadActiveConnection();
      switched = { type: "connection", name: target.name };
    }

    const client = await this.requireClient();

    if (typeof args.database === "number") {
      const total = await this.databaseCount();
      if (args.database < 0 || args.database >= total) {
        throw new Error(`库序号必须在 0 到 ${total - 1} 之间（当前实例 databases=${total}）`);
      }
      await client.select(args.database);
      this.currentDb = args.database;
      switched = { type: "database", database: args.database };
    }

    const config = this.requireConfig();
    const savedConnections = loadConfig().connections.map((c) => ({
      name: c.name,
      host: c.host,
      port: c.port,
      db: c.db || 0,
      env: normalizeEnv(c.env),
    }));

    return this.successResponse({
      ...this.envSummary(),
      host: config.host,
      port: config.port,
      database: this.currentDb,
      databases: await this.databaseCount(),
      switched,
      savedConnections,
    });
  }

  private successResponse(data: any) {
    return { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] };
  }

  private errorResponse(message: string) {
    return { content: [{ type: "text", text: `Error: ${message}` }], isError: true };
  }

  async run() {
    startWebServer(this);
    await this.initPromise;
    const transport = new StdioServerTransport();
    await this.server.connect(transport);
    console.error("[Redis MCP Server] Running on stdio");
  }
}

// ==================== Web Server ====================

async function probeConnection(config: RedisConnectionConfig): Promise<string> {
  const options: any = {
    host: config.host,
    port: config.port,
    db: config.db || 0,
    lazyConnect: true,
    enableOfflineQueue: false,
    connectTimeout: 5000,
    maxRetriesPerRequest: 1,
    retryStrategy: () => null,
  };
  if (config.password) options.password = decryptPassword(config.password);
  if (config.username) options.username = config.username;
  if (config.tls) options.tls = {};

  const client = new Redis(options);
  try {
    await client.connect();
    const pong = await client.call("PING");
    const dbs = await client.call("CONFIG", "GET", "databases").catch(() => null);
    const total = Array.isArray(dbs) ? parseInt(dbs[1], 10) : 16;
    return `连接成功（PING=${pong}，databases=${Number.isFinite(total) ? total : 16}）`;
  } finally {
    try {
      await client.quit();
    } catch {
      try {
        client.disconnect();
      } catch {
        /* ignore */
      }
    }
  }
}

function startWebServer(mcpServer: RedisServer) {
  const PORT = parseInt(process.env.MCP_WEB_PORT || "3457");
  const OPEN_BROWSER = process.env.MCP_OPEN_BROWSER === "true";
  const app = express();
  app.use(express.json());

  app.get("/api/connections", (_req, res) => {
    const config = loadConfig();
    res.json({
      activeConnection: config.activeConnection,
      connections: config.connections.map((c) => ({
        name: c.name,
        host: c.host,
        port: c.port,
        username: c.username || "",
        db: c.db || 0,
        tls: Boolean(c.tls),
        env: normalizeEnv(c.env),
        hasPassword: Boolean(c.password),
      })),
    });
  });

  app.post("/api/connections", (req, res) => {
    const { originalName, name, host, port, username, password, db, tls, env } = req.body || {};
    if (!name || !host) {
      return res.status(400).json({ error: "名称和主机不能为空" });
    }
    const config = loadConfig();
    const lookup = originalName || name;
    const existingIndex = config.connections.findIndex((c) => c.name === lookup);

    if (lookup !== name && config.connections.some((c) => c.name === name)) {
      return res.status(400).json({ error: `连接名称「${name}」已存在` });
    }

    const existing = existingIndex >= 0 ? config.connections[existingIndex] : null;
    const conn: RedisConnectionConfig = {
      name,
      host,
      port: Number(port) || 6379,
      username: username || undefined,
      db: Number(db) || 0,
      tls: Boolean(tls),
      env: normalizeEnv(env),
      password: password ? encryptPassword(String(password)) : existing?.password,
    };

    if (existingIndex >= 0) config.connections[existingIndex] = conn;
    else config.connections.push(conn);

    if (config.activeConnection === lookup && lookup !== name) {
      config.activeConnection = name;
    }
    saveConfig(config);

    const active = config.activeConnection === conn.name;
    if (active) {
      mcpServer.reloadActiveConnection().catch((err) => console.error("[web] 重连失败：", describeError(err)));
    }
    res.json({ success: true, name, env: conn.env, renamed: lookup !== name, active });
  });

  app.delete("/api/connections/:name", (req, res) => {
    const name = req.params.name;
    const config = loadConfig();
    const before = config.connections.length;
    config.connections = config.connections.filter((c) => c.name !== name);
    if (config.connections.length === before) {
      return res.status(404).json({ error: "连接不存在" });
    }
    if (config.activeConnection === name) config.activeConnection = null;
    saveConfig(config);
    res.json({ success: true });
  });

  app.post("/api/connections/:name/activate", async (req, res) => {
    const name = req.params.name;
    const config = loadConfig();
    const target = config.connections.find((c) => c.name === name);
    if (!target) return res.status(404).json({ error: "连接不存在" });
    config.activeConnection = name;
    saveConfig(config);
    try {
      await mcpServer.reloadActiveConnection();
      res.json({ success: true, env: normalizeEnv(target.env) });
    } catch (err) {
      res.status(500).json({ success: false, error: describeError(err) });
    }
  });

  app.post("/api/connections/test", async (req, res) => {
    const { originalName, name, host, port, username, password, db, tls } = req.body || {};
    const config = loadConfig();
    const saved = config.connections.find((c) => c.name === (originalName || name || ""));
    const candidate: RedisConnectionConfig = {
      name: name || saved?.name || "test",
      host: host || saved?.host || "127.0.0.1",
      port: Number(port) || saved?.port || 6379,
      username: username || saved?.username,
      db: Number(db) || 0,
      tls: Boolean(tls),
      password: password ? encryptPassword(String(password)) : saved?.password,
    };
    try {
      const message = await probeConnection(candidate);
      res.json({ success: true, message });
    } catch (err) {
      res.json({ success: false, message: describeError(err) });
    }
  });

  app.get("/api/permissions", (_req, res) => {
    res.json({
      permissions: loadPermissions(),
      defaults: DEFAULT_PERMISSIONS,
      labels: { env: ENV_LABEL, operation: OPERATION_LABEL },
    });
  });

  app.put("/api/permissions", (req, res) => {
    const body = req.body || {};
    const current = loadPermissions();
    const next: PermissionsConfig = {
      test: normalizeTemplate(body.test, current.test),
      prod: normalizeTemplate(body.prod, current.prod),
    };
    savePermissions(next);
    res.json({ success: true, permissions: next });
  });

  app.get("/api/tools", (_req, res) => {
    res.json({
      tools: mcpServer.getToolDefinitions(),
      policy: {
        operations: OPERATION_LABEL,
        envLabels: ENV_LABEL,
        defaultMaxItems: DEFAULT_MAX_ITEMS,
        maxItemsLimit: MAX_ITEMS_LIMIT,
        deniedCommands: Array.from(DENIED_CMDS.keys()),
      },
    });
  });

  app.post("/api/query", async (req, res) => {
    const command = String((req.body && req.body.command) || "");
    if (!command.trim()) return res.status(400).json({ error: "命令不能为空" });
    try {
      const result = await mcpServer.runAdhocCommand(command);
      res.json(result);
    } catch (err) {
      res.status(400).json({ error: describeError(err) });
    }
  });

  app.get("/", (_req, res) => {
    res.send(getHtmlPage());
  });

  const server = app.listen(PORT, () => {
    console.error(`[Web UI] Running on http://localhost:${PORT}`);
    if (OPEN_BROWSER) openBrowser(PORT);
  });

  server.on("error", (err: any) => {
    if (err.code === "EADDRINUSE") {
      console.error(
        `[Web UI] 端口 ${PORT} 已被占用（通常是另一个 MCP 实例在跑）。` +
          `本实例不提供 Web UI，但 MCP 工具照常可用，并会自动跟随配置文件里的激活连接变更。`
      );
    } else {
      console.error("[Web UI] Error:", describeError(err));
    }
  });
}

function openBrowser(port: number) {
  const url = `http://localhost:${port}`;
  const platform = process.platform;
  let cmd: string;
  if (platform === "darwin") cmd = `open "${url}"`;
  else if (platform === "win32") cmd = `start "${url}"`;
  else cmd = `xdg-open "${url}"`;
  exec(cmd, (err) => {
    if (err) console.error("[Web UI] 打开浏览器失败：", err.message);
  });
}

// ==================== HTML ====================

function getHtmlPage(): string {
  return `<!DOCTYPE html>
<html lang="zh">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Redis MCP Server</title>
<style>
*, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
:root {
  --bg: #0c0e14;
  --surface-1: #141722;
  --surface-2: #1b1f2e;
  --surface-3: #232839;
  --border: rgba(255,255,255,0.06);
  --text: #e4e4e7;
  --text-muted: #71717a;
  --accent: #e53e3e;
  --accent-soft: rgba(229,62,62,0.12);
  --green: #22c55e;
  --green-soft: rgba(34,197,94,0.12);
  --red-soft: rgba(239,68,68,0.12);
  --radius-sm: 8px;
  --radius-md: 12px;
  --radius-lg: 16px;
  --radius-xl: 20px;
  --shadow-sm: 0 1px 2px rgba(0,0,0,0.3), 0 1px 3px rgba(0,0,0,0.15);
  --shadow-md: 0 4px 6px rgba(0,0,0,0.25), 0 2px 4px rgba(0,0,0,0.15);
  --shadow-lg: 0 10px 25px rgba(0,0,0,0.35), 0 4px 10px rgba(0,0,0,0.2);
}
body {
  font-family: -apple-system, BlinkMacSystemFont, 'SF Pro Text', 'Segoe UI', Roboto, sans-serif;
  background: var(--bg);
  color: var(--text);
  min-height: 100vh;
  -webkit-font-smoothing: antialiased;
  -moz-osx-font-smoothing: grayscale;
  line-height: 1.5;
}
.container { max-width: 960px; margin: 0 auto; padding: 32px 24px; }
.header {
  text-align: center;
  margin-bottom: 32px;
  animation: fadeUp 0.4s cubic-bezier(0.2,0,0,1);
}
.header h1 {
  font-size: 20px;
  font-weight: 600;
  letter-spacing: -0.02em;
  text-wrap: balance;
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 10px;
}
.header h1 .redis-dot {
  width: 10px; height: 10px;
  background: var(--accent);
  border-radius: 50%;
  box-shadow: 0 0 12px rgba(229,62,62,0.5);
  animation: pulse 2s ease-in-out infinite;
}
.status-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 6px 14px;
  border-radius: 100px;
  font-size: 12px;
  font-weight: 500;
  margin-top: 12px;
  background: var(--surface-2);
  box-shadow: var(--shadow-sm);
  transition: background 0.2s, box-shadow 0.2s;
}
.status-pill .dot {
  width: 7px; height: 7px;
  border-radius: 50%;
  transition: background 0.3s, box-shadow 0.3s;
}
.status-pill.connected .dot { background: var(--green); box-shadow: 0 0 8px rgba(34,197,94,0.5); }
.status-pill.disconnected .dot { background: #ef4444; box-shadow: 0 0 8px rgba(239,68,68,0.4); }
.lang-switch {
  position: fixed;
  top: 16px; right: 16px;
  z-index: 100;
}
.lang-switch select {
  padding: 6px 10px;
  background: var(--surface-2);
  border: 1px solid var(--border);
  color: var(--text-muted);
  border-radius: var(--radius-sm);
  font-size: 12px;
  cursor: pointer;
  transition: border-color 0.2s;
}
.lang-switch select:hover { border-color: rgba(255,255,255,0.12); }
.tabs {
  display: flex;
  gap: 4px;
  padding: 4px;
  background: var(--surface-1);
  border-radius: var(--radius-md);
  margin-bottom: 24px;
  box-shadow: var(--shadow-sm), inset 0 1px 0 rgba(255,255,255,0.03);
  animation: fadeUp 0.5s cubic-bezier(0.2,0,0,1);
}
.tab {
  flex: 1;
  padding: 10px 16px;
  background: transparent;
  border: none;
  color: var(--text-muted);
  cursor: pointer;
  border-radius: var(--radius-sm);
  font-size: 13px;
  font-weight: 500;
  transition: background 0.2s cubic-bezier(0.2,0,0,1), color 0.2s, box-shadow 0.2s;
}
.tab:hover { color: var(--text); background: rgba(255,255,255,0.04); }
.tab:active { transform: scale(0.97); }
.tab.active {
  background: var(--surface-3);
  color: var(--text);
  box-shadow: var(--shadow-sm);
}
.card {
  background: var(--surface-1);
  border-radius: var(--radius-lg);
  padding: 24px;
  box-shadow: var(--shadow-md), inset 0 1px 0 rgba(255,255,255,0.03);
  animation: fadeUp 0.5s cubic-bezier(0.2,0,0,1);
  animation-fill-mode: both;
  overflow: hidden;
}
.card:nth-child(1) { animation-delay: 0.05s; }
.card:nth-child(2) { animation-delay: 0.1s; }
.card h2 {
  font-size: 15px;
  font-weight: 600;
  letter-spacing: -0.01em;
  margin-bottom: 20px;
  text-wrap: balance;
}
.grid { display: grid; grid-template-columns: 380px minmax(0, 1fr); gap: 16px; }
@media (max-width: 640px) { .grid { grid-template-columns: 1fr; } }
.form-group { margin-bottom: 14px; }
.form-group label {
  display: block;
  margin-bottom: 6px;
  color: var(--text-muted);
  font-size: 12px;
  font-weight: 500;
  text-transform: uppercase;
  letter-spacing: 0.04em;
}
.form-group input,
.form-group textarea {
  width: 100%;
  padding: 10px 12px;
  background: var(--bg);
  border: 1px solid var(--border);
  color: var(--text);
  border-radius: var(--radius-sm);
  font-size: 14px;
  font-family: inherit;
  outline: none;
  transition: border-color 0.2s, box-shadow 0.2s;
}
.form-group input:focus,
.form-group textarea:focus {
  border-color: rgba(229,62,62,0.4);
  box-shadow: 0 0 0 3px rgba(229,62,62,0.1);
}
.form-group input::placeholder,
.form-group textarea::placeholder { color: var(--text-muted); opacity: 0.6; }
.form-group .checkbox-label {
  display: flex;
  align-items: center;
  gap: 8px;
  cursor: pointer;
  font-size: 13px;
  color: var(--text-muted);
  text-transform: none;
  letter-spacing: 0;
}
.form-group .checkbox-label input[type="checkbox"] {
  width: 16px; height: 16px;
  accent-color: var(--accent);
  cursor: pointer;
}
.btn-row { display: flex; gap: 8px; margin-top: 16px; }
.btn {
  padding: 9px 16px;
  border: none;
  border-radius: var(--radius-sm);
  cursor: pointer;
  font-size: 13px;
  font-weight: 500;
  font-family: inherit;
  transition: background 0.15s, transform 0.1s, box-shadow 0.15s;
  white-space: nowrap;
}
.btn:active { transform: scale(0.96); }
.btn-primary {
  background: var(--accent);
  color: white;
  box-shadow: 0 1px 2px rgba(0,0,0,0.2);
}
.btn-primary:hover { background: #dc2626; box-shadow: 0 2px 8px rgba(229,62,62,0.3); }
.btn-secondary {
  background: var(--surface-3);
  color: var(--text-muted);
  box-shadow: var(--shadow-sm);
}
.btn-secondary:hover { color: var(--text); background: #2a2f42; }
.btn-danger { background: var(--red-soft); color: #f87171; }
.btn-danger:hover { background: rgba(239,68,68,0.2); }
.btn-success { background: var(--green-soft); color: #4ade80; }
.btn-success:hover { background: rgba(34,197,94,0.2); }
.btn-sm { padding: 6px 12px; font-size: 12px; }
.conn-list { display: grid; gap: 10px; }
.conn-item {
  background: var(--bg);
  padding: 14px 16px;
  border-radius: var(--radius-md);
  display: flex;
  justify-content: space-between;
  align-items: center;
  border: 1px solid var(--border);
  transition: border-color 0.2s, box-shadow 0.2s, transform 0.15s;
  animation: fadeUp 0.3s cubic-bezier(0.2,0,0,1);
  animation-fill-mode: both;
}
.conn-item:nth-child(1) { animation-delay: 0.12s; }
.conn-item:nth-child(2) { animation-delay: 0.16s; }
.conn-item:nth-child(3) { animation-delay: 0.20s; }
.conn-item:hover { border-color: rgba(255,255,255,0.1); box-shadow: var(--shadow-sm); }
.conn-item.active {
  border-color: rgba(229,62,62,0.35);
  box-shadow: 0 0 0 1px rgba(229,62,62,0.15), var(--shadow-sm);
}
.conn-info { flex: 1; min-width: 0; }
.conn-info h3 {
  font-size: 14px;
  font-weight: 600;
  margin-bottom: 2px;
  color: var(--text);
}
.conn-item.active .conn-info h3 { color: var(--accent); }
.conn-info p {
  font-size: 12px;
  color: var(--text-muted);
  font-variant-numeric: tabular-nums;
}
.conn-actions { display: flex; gap: 6px; margin-left: 12px; }
.blacklist-pattern {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 12px 14px;
  background: var(--bg);
  border-radius: var(--radius-sm);
  margin-bottom: 6px;
  border: 1px solid var(--border);
  transition: border-color 0.2s;
  animation: fadeUp 0.3s cubic-bezier(0.2,0,0,1);
  animation-fill-mode: both;
}
.blacklist-pattern:hover { border-color: rgba(255,255,255,0.1); }
.blacklist-pattern input[type="checkbox"] {
  width: 16px; height: 16px;
  accent-color: var(--accent);
  flex-shrink: 0;
}
.blacklist-pattern .pattern-text { flex: 1; min-width: 0; }
.blacklist-pattern code {
  font-size: 12px;
  font-family: 'SF Mono', 'Fira Code', monospace;
  color: #fbbf24;
  word-break: break-all;
}
.blacklist-pattern .pattern-desc {
  font-size: 11px;
  color: var(--text-muted);
  margin-top: 2px;
}
.add-pattern-form {
  display: flex;
  gap: 8px;
  margin-top: 16px;
  padding: 14px;
  background: var(--bg);
  border-radius: var(--radius-md);
  border: 1px dashed rgba(255,255,255,0.1);
}
.add-pattern-form input {
  flex: 1;
  padding: 8px 12px;
  background: var(--surface-2);
  border: 1px solid var(--border);
  color: var(--text);
  border-radius: var(--radius-sm);
  font-size: 13px;
  font-family: inherit;
  outline: none;
  transition: border-color 0.2s;
}
.add-pattern-form input:focus { border-color: rgba(229,62,62,0.4); }
.add-pattern-form input::placeholder { color: var(--text-muted); opacity: 0.5; }
.test-box {
  margin-top: 20px;
  padding-top: 20px;
  border-top: 1px solid var(--border);
}
.test-box h3 {
  font-size: 13px;
  font-weight: 600;
  margin-bottom: 10px;
  color: var(--text-muted);
}
.test-input-row { display: flex; gap: 8px; }
.test-input-row input {
  flex: 1;
  padding: 10px 12px;
  background: var(--bg);
  border: 1px solid var(--border);
  color: var(--text);
  border-radius: var(--radius-sm);
  font-size: 13px;
  font-family: 'SF Mono', 'Fira Code', monospace;
  outline: none;
  transition: border-color 0.2s, box-shadow 0.2s;
}
.test-input-row input:focus {
  border-color: rgba(229,62,62,0.4);
  box-shadow: 0 0 0 3px rgba(229,62,62,0.1);
}
.test-result {
  margin-top: 10px;
  padding: 12px 14px;
  background: var(--bg);
  border-radius: var(--radius-sm);
  font-family: 'SF Mono', 'Fira Code', monospace;
  font-size: 13px;
  white-space: pre-wrap;
  border: 1px solid var(--border);
  animation: fadeUp 0.2s cubic-bezier(0.2,0,0,1);
}
.badge {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 3px 10px;
  border-radius: 100px;
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.05em;
}
.badge-green { background: var(--green-soft); color: #4ade80; }
.badge-red { background: var(--red-soft); color: #f87171; }
.empty-state {
  text-align: center;
  padding: 32px 16px;
  color: var(--text-muted);
  font-size: 13px;
}
@keyframes fadeUp {
  from { opacity: 0; transform: translateY(8px); }
  to { opacity: 1; transform: translateY(0); }
}
@keyframes pulse {
  0%, 100% { opacity: 1; }
  50% { opacity: 0.5; }
}
.tool-card {
  display: flex;
  align-items: center;
  gap: 12px;
  background: var(--bg);
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  padding: 10px 14px;
  transition: border-color 0.2s, box-shadow 0.2s;
  animation: fadeUp 0.3s cubic-bezier(0.2,0,0,1);
  animation-fill-mode: both;
  min-width: 0;
}
.tool-card:hover { border-color: rgba(255,255,255,0.1); box-shadow: var(--shadow-sm); }
.tool-header { display: flex; align-items: center; gap: 8px; flex-shrink: 0; width: 200px; }
.tool-name {
  font-family: 'SF Mono', 'Fira Code', monospace;
  font-size: 12px;
  font-weight: 600;
  color: #fbbf24;
}
.tool-badge {
  font-size: 10px;
  padding: 1px 7px;
  border-radius: 100px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  flex-shrink: 0;
}
.tool-badge-read { background: var(--green-soft); color: #4ade80; }
.tool-badge-write { background: var(--accent-soft); color: #f87171; }
.tool-badge-admin { background: rgba(168,85,247,0.12); color: #c084fc; }
.tool-desc { font-size: 12px; color: var(--text-muted); line-height: 1.4; flex: 1; min-width: 0; word-break: break-word; }
.tool-params { display: flex; flex-wrap: wrap; gap: 4px; flex-shrink: 0; }
.tool-param {
  font-family: 'SF Mono', 'Fira Code', monospace;
  font-size: 10px;
  padding: 2px 6px;
  background: var(--surface-2);
  border-radius: 3px;
  color: var(--text-muted);
}
.tool-param.required { color: #fbbf24; background: rgba(251,191,36,0.08); }
.tool-group-title {
  font-size: 11px;
  font-weight: 600;
  color: var(--text-muted);
  text-transform: uppercase;
  letter-spacing: 0.06em;
  margin: 16px 0 8px;
  padding-bottom: 6px;
  border-bottom: 1px solid var(--border);
}
.tool-group-title:first-child { margin-top: 0; }
.env-badge { display:inline-block; padding:1px 8px; border-radius:999px; font-size:11px; font-weight:600; margin-left:6px; vertical-align:middle; }
.env-badge.test { background: rgba(34,197,94,0.14); color:#4ade80; border:1px solid rgba(34,197,94,0.3); }
.env-badge.prod { background: rgba(239,68,68,0.14); color:#f87171; border:1px solid rgba(239,68,68,0.3); }
.perm-grid { display:grid; grid-template-columns:1fr 1fr; gap:16px; margin:16px 0; }
.perm-card { background: var(--surface-2); border:1px solid var(--border); border-radius: var(--radius-md); padding:16px; }
.perm-card h3 { font-size:14px; margin-bottom:12px; }
.perm-row { display:flex; align-items:center; justify-content:space-between; gap:12px; padding:9px 0; border-bottom:1px solid var(--border); font-size:13px; }
.perm-row:last-child { border-bottom:none; }
.perm-label { color: var(--text-muted); }
.hint { color: var(--text-muted); font-size:12px; margin-bottom:12px; line-height:1.6; }
.conn-title { font-weight:600; font-size:14px; display:flex; align-items:center; gap:8px; min-width:0; }
.conn-meta { color: var(--text-muted); font-size:12px; margin-top:2px; }
@media (max-width: 760px) { .perm-grid { grid-template-columns: 1fr; } }

.toast { position: fixed; right: 24px; bottom: 24px; background: #111827; color: var(--text); border:1px solid var(--border); border-left:3px solid var(--accent); padding:10px 16px; border-radius:8px; font-size:13px; box-shadow:0 8px 24px rgba(0,0,0,.45); z-index:200; animation: toastIn .18s ease; }
.toast.error { border-left-color: #ef4444; }
@keyframes toastIn { from { opacity:0; transform: translateY(6px); } to { opacity:1; transform:none; } }
/* --- 连接列表 / 表单微调 --- */
.conn-list { display: flex; flex-direction: column; gap: 10px; }
.conn-item.active .conn-title { color: var(--accent); }
.conn-item.editing { border-color: rgba(234,179,8,0.55); box-shadow: 0 0 0 1px rgba(234,179,8,0.25); }
.conn-meta { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.conn-actions { flex-shrink: 0; flex-wrap: nowrap; }
.conn-name { overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
.env-badge { flex-shrink:0; }
.conn-actions .btn-sm { padding:4px 9px; font-size:11px; }

/* --- 工具卡：左名称+参数，右描述 --- */
.tool-card { display: grid; grid-template-columns: 220px minmax(0, 1fr); align-items: start; gap: 16px; }
.tool-head { display: flex; flex-direction: column; gap: 6px; min-width: 0; }
.tool-args { display: flex; flex-wrap: wrap; gap: 4px; }
.tool-desc { font-size: 12px; color: var(--text-muted); line-height: 1.6; }

/* --- 复选框跟随主题 --- */
input[type="checkbox"] { accent-color: var(--accent); width: 14px; height: 14px; cursor: pointer; }
.form-group select { width: 100%; background: var(--bg); color: var(--text); border: 1px solid var(--border); border-radius: var(--radius-sm); padding: 10px 12px; font-size: 13px; font-family: inherit; cursor: pointer; }
.form-group select:focus { outline: none; border-color: var(--accent); }
.form-group input:not([type="checkbox"]), .form-group textarea { width: 100%; }
.checkbox-label input[type="checkbox"] { margin-right: 8px; }

/* --- 多命令结果 --- */
.result-block { border-top: 1px solid var(--border); padding-top: 8px; margin-top: 8px; }
.result-cmd { font-family: 'SF Mono','Fira Code',monospace; color: var(--accent); font-size: 12px; margin-bottom: 4px; }
.result-err { color: #f87171; }

@media (max-width: 860px) {
  .tool-card { grid-template-columns: 1fr; gap: 8px; }
  .conn-item { flex-direction: column; align-items: flex-start; gap: 10px; }
  .conn-actions { margin-left: 0; }
}

.result-block pre { margin: 0; font-family: 'SF Mono','Fira Code',monospace; font-size: 12px; color: var(--text); white-space: pre-wrap; word-break: break-all; }
.hint-sm { color: var(--text-muted); font-size: 11px; }
</style></head>
<body>
<div class="container">
<div class="header">
<h1>Redis MCP Server</h1>
<div class="status-pill disconnected" id="statusBar"><span class="dot"></span><span id="statusText">连接中...</span></div>
<div class="lang-switch"><button class="btn btn-sm btn-secondary" onclick="toggleLang()" id="langBtn">EN</button></div>
</div>

<div class="tabs">
<button class="tab active" data-tab="connections" onclick="switchTab('connections')" data-en="Connections">连接管理</button>
<button class="tab" data-tab="permissions" onclick="switchTab('permissions')" data-en="Permissions">权限配置</button>
<button class="tab" data-tab="query" onclick="switchTab('query')" data-en="Query">查询测试</button>
<button class="tab" data-tab="tools" onclick="switchTab('tools')" data-en="Tools &amp; Policy">工具与策略</button>
</div>

<div id="connections-tab" class="tab-content">
<div class="grid">
<div class="card">
<h2 id="connFormTitle" data-en="Add Connection">添加连接</h2>
<form id="connForm">
<div class="form-group"><label data-en="Name">名称</label><input name="name" placeholder="my-redis" required></div>
<div class="form-group"><label data-en="Environment">环境标识</label><select name="env"><option value="test" data-en="Test">测试库</option><option value="prod" data-en="Production">正式库</option></select></div>
<div class="form-group"><label data-en="Host">主机</label><input name="host" value="127.0.0.1" required></div>
<div class="form-group"><label data-en="Port">端口</label><input name="port" type="number" value="6379"></div>
<div class="form-group"><label data-en="Username">用户名</label><input name="username" placeholder="留空使用默认" data-en-ph="Leave empty for default"></div>
<div class="form-group"><label data-en="Password">密码</label><input name="password" type="password" placeholder="留空不修改" data-en-ph="Leave empty to keep"></div>
<div class="form-group"><label data-en="Database">数据库</label><input name="db" type="number" value="0" min="0"></div>
<div class="form-group"><label class="checkbox-label"><input name="tls" type="checkbox" data-en="Use TLS">使用 TLS</label></div>
<div class="btn-row">
<button type="button" class="btn btn-secondary" onclick="testConn()" data-en="Test">测试连接</button>
<button type="submit" class="btn btn-primary" data-en="Save">保存</button>
<button type="button" class="btn btn-secondary" onclick="resetForm()" data-en="Clear">清空</button>
</div>
</form>
</div>
<div class="card">
<h2 data-en="Saved Connections">已保存连接</h2>
<div id="connList" class="conn-list"></div>
</div>
</div>
</div>

<div id="permissions-tab" class="tab-content" style="display:none">
<div class="card">
<h2 data-en="Permission Templates">权限模板</h2>
<p class="hint" data-en="Permissions are bound to the environment tag, not to a single connection: change a template once and every connection with that tag follows. Read-only commands are never gated.">权限绑在环境标识上，不是绑在单个连接上：改一次模板，所有使用该标识的连接立即生效。只读命令不受限制。</p>
<div class="perm-grid">
<div class="perm-card"><h3 data-en="Test">测试库</h3><div id="perm-test"></div></div>
<div class="perm-card"><h3 data-en="Production">正式库</h3><div id="perm-prod"></div></div>
</div>
<div class="btn-row"><button class="btn btn-primary" onclick="savePermissions()" data-en="Save">保存</button></div>
</div>
</div>

<div id="query-tab" class="tab-content" style="display:none">
<div class="card">
<h2 data-en="Query Tester">查询测试</h2>
<p class="hint" data-en="Commands are validated the same way as tool calls: read-only commands pass, writes follow the active connection's environment permissions.">命令按与工具调用相同的规则校验：只读命令直接放行，写命令受当前连接的环境权限限制。</p>
<div class="form-group">
<textarea id="queryInput" rows="3" placeholder="GET mykey&#10;HGETALL myhash&#10;SCAN 0 MATCH user:* COUNT 20" style="font-family:'SF Mono','Fira Code',monospace"></textarea>
</div>
<div class="btn-row"><button class="btn btn-primary" onclick="executeQuery()" data-en="Execute">执行</button></div>
<div id="queryResult" class="test-result" style="display:none"></div>
</div>
</div>

<div id="tools-tab" class="tab-content" style="display:none">
<div class="card">
<h2 data-en="MCP Tools">MCP 工具</h2>
<p class="hint" data-en="Exactly three tools are exposed: a safe read channel, a gated write channel, and a context switcher.">对外只暴露三个工具：一个安全的只读通道，一个受门控的写入通道，一个上下文切换入口。</p>
<div id="toolsList"></div>
</div>
<div class="card" style="margin-top:16px">
<h2 data-en="Policy">策略</h2>
<div id="policyList"></div>
</div>
</div>
</div>

<script>
var API = '';
var currentLang = localStorage.getItem('redis-mcp-lang') || 'cn';
var state = { connections: [], active: null, permissions: { test: {}, prod: {} }, tools: [], policy: {}, editing: null };

var I18N = {
  cn: {
    connecting: '连接中...', connected: '已连接', disconnected: '未连接',
    noConns: '暂无保存的连接', active: '使用中', activate: '使用', edit: '编辑', test: '测试', del: '删除',
    saved: '已保存', deleted: '已删除', confirmDelete: '确定删除此连接？',
    testEnv: '测试库', prodEnv: '正式库', addConn: '添加连接', editConn: '编辑连接',
    opWrite: '写入（SET / HSET / LPUSH …）', opDelete: '删除（DEL / UNLINK / EXPIRE …）',
    opAdmin: '管理（CONFIG / CLIENT / CLUSTER …）', opDangerous: '高危（FLUSHALL / EVAL / SHUTDOWN）',
    permSaved: '权限已保存', policyOps: '操作类别', policyDenied: '始终拒绝的命令', policyLimit: '结果上限（默认 / 最大）',
    executing: '执行中...', passed: '已放行', blocked: '被拦截', inputRequired: '请输入命令',
    savedList: '已保存连接'
  },
  en: {
    connecting: 'Connecting...', connected: 'Connected', disconnected: 'Disconnected',
    noConns: 'No saved connections', active: 'Active', activate: 'Use', edit: 'Edit', test: 'Test', del: 'Delete',
    saved: 'saved', deleted: 'deleted', confirmDelete: 'Delete this connection?',
    testEnv: 'Test', prodEnv: 'Production', addConn: 'Add Connection', editConn: 'Edit Connection',
    opWrite: 'Write (SET / HSET / LPUSH …)', opDelete: 'Delete (DEL / UNLINK / EXPIRE …)',
    opAdmin: 'Admin (CONFIG / CLIENT / CLUSTER …)', opDangerous: 'High risk (FLUSHALL / EVAL / SHUTDOWN)',
    permSaved: 'Permissions saved', policyOps: 'Operations', policyDenied: 'Always denied', policyLimit: 'Result limit (default / max)',
    executing: 'Executing...', passed: 'Passed', blocked: 'Blocked', inputRequired: 'Please enter a command',
    savedList: 'Saved connections'
  }
};
var OPS = ['write', 'delete', 'admin', 'dangerous'];

function t(key) { return (I18N[currentLang] && I18N[currentLang][key]) || key; }
function $(id) { return document.getElementById(id); }
function esc(value) {
  return String(value == null ? '' : value)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function toast(message, isError) {
  var el = document.createElement('div');
  el.className = 'toast' + (isError ? ' error' : '');
  el.textContent = message;
  document.body.appendChild(el);
  setTimeout(function () { el.remove(); }, 2800);
}

async function api(path, options) {
  var res = await fetch(API + path, options);
  var data = await res.json().catch(function () { return {}; });
  if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
  return data;
}

function applyTranslations() {
  document.querySelectorAll('[data-en]').forEach(function (el) {
    if (!el.getAttribute('data-cn')) el.setAttribute('data-cn', el.textContent);
    el.textContent = currentLang === 'cn' ? el.getAttribute('data-cn') : el.getAttribute('data-en');
  });
  document.querySelectorAll('[data-en-ph]').forEach(function (el) {
    if (!el.getAttribute('data-cn-ph')) el.setAttribute('data-cn-ph', el.getAttribute('placeholder') || '');
    el.setAttribute('placeholder', currentLang === 'cn' ? el.getAttribute('data-cn-ph') : el.getAttribute('data-en-ph'));
  });
  var langBtn = $('langBtn');
  if (langBtn) langBtn.textContent = currentLang === 'cn' ? 'EN' : '中文';
  renderConnections();
  renderPermissions();
  renderTools();
  renderPolicy();
}

function toggleLang() {
  currentLang = currentLang === 'cn' ? 'en' : 'cn';
  localStorage.setItem('redis-mcp-lang', currentLang);
  applyTranslations();
}

function switchTab(tab) {
  document.querySelectorAll('.tab-content').forEach(function (el) { el.style.display = 'none'; });
  document.querySelectorAll('.tab').forEach(function (el) { el.classList.remove('active'); });
  $('' + tab + '-tab').style.display = 'block';
  var btn = document.querySelector('.tab[data-tab="' + tab + '"]');
  if (btn) btn.classList.add('active');
  if (tab === 'tools') loadTools();
  if (tab === 'permissions') loadPermissions();
  if (tab === 'connections') loadConnections();
  if (history.replaceState) history.replaceState(null, '', '#' + tab);
}

function setStatus(text, ok) {
  var pill = $('statusBar');
  if (!pill) return;
  pill.className = 'status-pill ' + (ok ? 'connected' : 'disconnected');
  $('statusText').textContent = text;
}

async function loadConnections() {
  try {
    var data = await api('/api/connections');
    state.connections = data.connections || [];
    state.active = data.activeConnection;
    var active = state.connections.filter(function (c) { return c.name === state.active; })[0];
    if (active) setStatus(t('connected') + ' · ' + active.name + ' (' + active.host + ':' + active.port + ' / ' + (active.db || 0) + ')', true);
    else setStatus(t('disconnected'), false);
    renderConnections();
  } catch (err) {
    setStatus(t('disconnected'), false);
    toast(err.message, true);
  }
}

function renderConnections() {
  var list = $('connList');
  if (!list) return;
  if (!state.connections.length) {
    list.innerHTML = '<div class="empty-state">' + t('noConns') + '</div>';
    return;
  }
  list.innerHTML = state.connections.map(function (c) {
    var isActive = c.name === state.active;
    var envLabel = c.env === 'test' ? t('testEnv') : t('prodEnv');
    var actions = isActive
      ? '<span class="badge badge-green">' + t('active') + '</span>'
      : '<button class="btn btn-sm btn-secondary" data-act="activate" data-name="' + esc(c.name) + '">' + t('activate') + '</button>';
    actions += '<button class="btn btn-sm btn-secondary" data-act="edit" data-name="' + esc(c.name) + '">' + t('edit') + '</button>';
    actions += '<button class="btn btn-sm btn-secondary" data-act="test" data-name="' + esc(c.name) + '">' + t('test') + '</button>';
    actions += '<button class="btn btn-sm btn-danger" data-act="delete" data-name="' + esc(c.name) + '">' + t('del') + '</button>';
    return '<div class="conn-item' + (isActive ? ' active' : '') + (state.editing === c.name ? ' editing' : '') + '">' +
      '<div class="conn-info"><div class="conn-title"><span class="conn-name">' + esc(c.name) +
      '</span><span class="env-badge ' + c.env + '">' + envLabel + '</span></div>' +
      '<div class="conn-meta">' + esc(c.host) + ':' + c.port + ' / db ' + (c.db || 0) + (c.tls ? ' / TLS' : '') + '</div></div>' +
      '<div class="conn-actions">' + actions + '</div></div>';
  }).join('');
}

function findConnection(name) {
  return state.connections.filter(function (c) { return c.name === name; })[0] || null;
}

function fillForm(conn) {
  var form = $('connForm');
  if (!form) return;
  state.editing = conn ? conn.name : null;
  $('connFormTitle').textContent = conn ? t('editConn') : t('addConn');
  form.elements.name.value = conn ? conn.name : '';
  form.elements.host.value = conn ? conn.host : '127.0.0.1';
  form.elements.port.value = conn ? conn.port : 6379;
  form.elements.username.value = conn ? conn.username || '' : '';
  form.elements.password.value = '';
  form.elements.password.placeholder = conn && conn.hasPassword
    ? (currentLang === 'cn' ? '已设置，留空则不修改' : 'Already set, leave empty to keep')
    : (currentLang === 'cn' ? '无密码请留空' : 'Leave empty if none');
  form.elements.db.value = conn ? conn.db || 0 : 0;
  form.elements.tls.checked = conn ? Boolean(conn.tls) : false;
  form.elements.env.value = conn ? conn.env : 'test';
  renderConnections();
}

function resetForm() { fillForm(null); }

function readForm() {
  var form = $('connForm');
  return {
    originalName: state.editing || '',
    name: form.elements.name.value.trim(),
    host: form.elements.host.value.trim(),
    port: Number(form.elements.port.value) || 6379,
    username: form.elements.username.value.trim(),
    password: form.elements.password.value,
    db: Number(form.elements.db.value) || 0,
    tls: form.elements.tls.checked,
    env: form.elements.env.value
  };
}

async function saveConn(ev) {
  if (ev) ev.preventDefault();
  var payload = readForm();
  if (!payload.name || !payload.host) { toast(currentLang === 'cn' ? '名称和主机不能为空' : 'Name and host are required', true); return; }
  try {
    await api('/api/connections', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    toast(payload.name + ' ' + t('saved'));
    state.editing = null;
    await loadConnections();
    fillForm(findConnection(payload.name));
  } catch (err) {
    toast(err.message, true);
  }
}

async function activateConn(name) {
  try {
    await api('/api/connections/' + encodeURIComponent(name) + '/activate', { method: 'POST' });
    await loadConnections();
    toast(name + ' ' + (currentLang === 'cn' ? '已切换' : 'activated'));
  } catch (err) {
    toast(err.message, true);
  }
}

async function deleteConn(name) {
  if (!confirm(t('confirmDelete'))) return;
  try {
    await api('/api/connections/' + encodeURIComponent(name), { method: 'DELETE' });
    toast(name + ' ' + t('deleted'));
    if (state.editing === name) fillForm(null);
    await loadConnections();
  } catch (err) {
    toast(err.message, true);
  }
}

async function runTest(payload) {
  try {
    var res = await api('/api/connections/test', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    toast(res.message, !res.success);
  } catch (err) {
    toast(err.message, true);
  }
}

function testConn() { runTest(readForm()); }
function testConnByName(name) { runTest({ name: name }); }
function editConn(name) { fillForm(findConnection(name)); }

async function loadPermissions() {
  try {
    var data = await api('/api/permissions');
    state.permissions = data.permissions || { test: {}, prod: {} };
    renderPermissions();
  } catch (err) {
    toast(err.message, true);
  }
}

function renderPermissions() {
  ['test', 'prod'].forEach(function (env) {
    var box = $('perm-' + env);
    if (!box) return;
    var template = state.permissions[env] || {};
    box.innerHTML = OPS.map(function (op) {
      var label = t('op' + op.charAt(0).toUpperCase() + op.slice(1));
      return '<label class="perm-row"><span class="perm-label">' + label + '</span>' +
        '<input type="checkbox" data-env="' + env + '" data-op="' + op + '"' + (template[op] ? ' checked' : '') + '></label>';
    }).join('');
  });
}

async function savePermissions() {
  var payload = { test: {}, prod: {} };
  document.querySelectorAll('#permissions-tab input[data-op]').forEach(function (input) {
    payload[input.getAttribute('data-env')][input.getAttribute('data-op')] = input.checked;
  });
  try {
    await api('/api/permissions', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    state.permissions = payload;
    toast(t('permSaved'));
  } catch (err) {
    toast(err.message, true);
  }
}

async function executeQuery() {
  var command = $('queryInput').value;
  var box = $('queryResult');
  if (!command.trim()) { toast(t('inputRequired'), true); return; }
  box.style.display = 'block';
  box.textContent = t('executing');
  try {
    var result = await api('/api/query', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ command: command })
    });
    var head = esc(result.connection) + ' · ' + esc(result.envLabel) + ' · db ' + result.database;
    var blocks = (result.results || []).map(function (item) {
      var body = item.error
        ? '<div class="result-err">' + esc(item.error) + '</div>'
        : '<pre>' + esc(JSON.stringify(item.result, null, 2)) + '</pre>';
      return '<div class="result-block"><div class="result-cmd">&gt; ' + esc(item.raw) +
        (item.truncated ? ' <span class="hint-sm">（已截断）</span>' : '') + '</div>' + body + '</div>';
    }).join('');
    box.innerHTML = '<div class="hint">' + head + '</div>' + blocks;
    box.style.color = 'var(--text)';
  } catch (err) {
    box.textContent = err.message;
    box.style.color = '#f87171';
  }
}

async function loadTools() {
  try {
    var data = await api('/api/tools');
    state.tools = data.tools || [];
    state.policy = data.policy || {};
    renderTools();
    renderPolicy();
  } catch (err) {
    toast(err.message, true);
  }
}

function renderTools() {
  var box = $('toolsList');
  if (!box) return;
  if (!state.tools.length) { box.innerHTML = ''; return; }
  box.innerHTML = state.tools.map(function (tool) {
    var schema = tool.inputSchema || {};
    var props = schema.properties || {};
    var required = schema.required || [];
    var params = Object.keys(props).map(function (key) {
      var isRequired = required.indexOf(key) >= 0;
      return '<span class="tool-param' + (isRequired ? ' required' : '') + '" title="' + esc(props[key].description || '') + '">' + esc(key) + '</span>';
    }).join('');
    return '<div class="tool-card"><div class="tool-head"><span class="tool-name">' + esc(tool.name) + '</span>' +
      '<div class="tool-args">' + params + '</div></div>' +
      '<div class="tool-desc">' + esc(tool.description) + '</div></div>';
  }).join('');
}

function policyRow(key, value) {
  return '<div class="perm-row"><span class="perm-label">' + esc(key) + '</span><span>' + esc(value) + '</span></div>';
}

function renderPolicy() {
  var box = $('policyList');
  if (!box) return;
  var policy = state.policy || {};
  var ops = Object.keys(policy.operations || {}).join(' / ');
  var denied = (policy.deniedCommands || []).join(', ');
  var limit = (policy.defaultMaxItems || '-') + ' / ' + (policy.maxItemsLimit || '-');
  box.innerHTML = policyRow(t('policyOps'), ops) + policyRow(t('policyDenied'), denied) + policyRow(t('policyLimit'), limit);
}

function init() {
  applyTranslations();
  $('connForm').addEventListener('submit', saveConn);
  $('connList').addEventListener('click', function (ev) {
    var btn = ev.target.closest('[data-act]');
    if (!btn) return;
    var name = btn.getAttribute('data-name');
    var act = btn.getAttribute('data-act');
    if (act === 'activate') activateConn(name);
    else if (act === 'edit') editConn(name);
    else if (act === 'test') testConnByName(name);
    else if (act === 'delete') deleteConn(name);
  });
  loadConnections();
  loadPermissions();
  var initial = (window.location.hash || '').replace('#', '');
  if (['connections', 'permissions', 'query', 'tools'].indexOf(initial) >= 0) switchTab(initial);
  else switchTab('connections');
}

init();
</script>
</body>
</html>`;
}

// ==================== Start ====================

const server = new RedisServer();
server.run().catch(console.error);
