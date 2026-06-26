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
import { randomUUID } from "crypto";
import { readFileSync, writeFileSync, existsSync, mkdirSync } from "fs";
import { join } from "path";
import { homedir } from "os";
import { createCipheriv, createDecipheriv, randomBytes } from "crypto";
import { exec } from "child_process";

const require = createRequire(import.meta.url);
const Redis = require("ioredis");

// ==================== Types ====================

interface RedisConnectionConfig {
  name: string;
  host: string;
  port: number;
  password?: string;
  db?: number;
  username?: string;
  tls?: boolean;
}

interface ConfigData {
  activeConnection: string | null;
  connections: RedisConnectionConfig[];
}

interface CommandBlacklistPattern {
  id: string;
  pattern: string;
  description: string;
  enabled: boolean;
}

interface CommandBlacklistConfig {
  enabled: boolean;
  patterns: CommandBlacklistPattern[];
}

// ==================== Constants ====================

const CONFIG_DIR = join(homedir(), ".redis-mcp");
const CONFIG_FILE = join(CONFIG_DIR, "connections.json");
const BLACKLIST_FILE = join(CONFIG_DIR, "command-blacklist.json");
const KEY_FILE = join(CONFIG_DIR, ".key");

const DEFAULT_BLACKLIST_PATTERNS: CommandBlacklistPattern[] = [
  { id: "1", pattern: "^FLUSHALL$", description: "Flush all databases", enabled: true },
  { id: "2", pattern: "^FLUSHDB$", description: "Flush current database", enabled: true },
  { id: "3", pattern: "^SHUTDOWN$", description: "Shutdown Redis server", enabled: true },
  { id: "4", pattern: "^DEBUG\\s+SEGFAULT", description: "Debug segfault", enabled: true },
  { id: "5", pattern: "^CONFIG\\s+SET", description: "Change Redis config", enabled: true },
  { id: "6", pattern: "^CONFIG\\s+REWRITE", description: "Rewrite Redis config", enabled: true },
  { id: "7", pattern: "^SLAVEOF", description: "Set replication", enabled: true },
  { id: "8", pattern: "^REPLICAOF", description: "Set replication", enabled: true },
  { id: "9", pattern: "^CLUSTER\\s+", description: "Cluster commands", enabled: true },
  { id: "10", pattern: "^RESET$", description: "Reset connection", enabled: true },
];

// ==================== Helpers ====================

function ensureConfigDir() {
  if (!existsSync(CONFIG_DIR)) {
    mkdirSync(CONFIG_DIR, { recursive: true });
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

function loadConfig(): ConfigData {
  ensureConfigDir();
  if (existsSync(CONFIG_FILE)) {
    try {
      const data = JSON.parse(readFileSync(CONFIG_FILE, "utf-8"));
      return {
        activeConnection: data.activeConnection || null,
        connections: data.connections || [],
      };
    } catch {
      return { activeConnection: null, connections: [] };
    }
  }
  return { activeConnection: null, connections: [] };
}

function saveConfig(config: ConfigData) {
  ensureConfigDir();
  writeFileSync(CONFIG_FILE, JSON.stringify(config, null, 2));
}

function loadBlacklist(): CommandBlacklistConfig {
  ensureConfigDir();
  if (existsSync(BLACKLIST_FILE)) {
    try {
      return JSON.parse(readFileSync(BLACKLIST_FILE, "utf-8"));
    } catch {
      return { enabled: true, patterns: DEFAULT_BLACKLIST_PATTERNS };
    }
  }
  return { enabled: true, patterns: DEFAULT_BLACKLIST_PATTERNS };
}

function saveBlacklist(config: CommandBlacklistConfig) {
  ensureConfigDir();
  writeFileSync(BLACKLIST_FILE, JSON.stringify(config, null, 2));
}

function checkCommandBlacklist(command: string): { blocked: boolean; reason?: string } {
  const config = loadBlacklist();
  if (!config.enabled) return { blocked: false };

  const normalized = command.trim().toUpperCase();
  for (const pattern of config.patterns) {
    if (!pattern.enabled) continue;
    try {
      const regex = new RegExp(pattern.pattern, "i");
      if (regex.test(normalized)) {
        return { blocked: true, reason: `Blocked by rule: ${pattern.description}` };
      }
    } catch {
      continue;
    }
  }
  return { blocked: false };
}

function getCurrentConnection(): RedisConnectionConfig {
  const config = loadConfig();
  if (config.activeConnection) {
    const conn = config.connections.find((c) => c.name === config.activeConnection);
    if (conn) return conn;
  }
  return {
    name: "default",
    host: process.env.REDIS_HOST || "localhost",
    port: parseInt(process.env.REDIS_PORT || "6379"),
    password: process.env.REDIS_PASSWORD || undefined,
    db: parseInt(process.env.REDIS_DB || "0"),
    username: process.env.REDIS_USERNAME || undefined,
    tls: process.env.REDIS_TLS === "true",
  };
}

// ==================== Redis Server Class ====================

class RedisServer {
  private server: Server;
  private redis: any = null;
  private currentDb: number = 0;

  constructor() {
    this.server = new Server(
      { name: "redis-mcp-server", version: "1.0.0" },
      { capabilities: { tools: {} } }
    );
    this.initializeRedis();
    this.setupToolHandlers();
    this.server.onerror = (error) => console.error("[MCP Error]", error);
    process.on("SIGINT", async () => {
      await this.redis?.quit();
      await this.server.close();
      process.exit(0);
    });
  }

  private initializeRedis() {
    const config = getCurrentConnection();
    this.connect(config);
  }

  private connect(config: RedisConnectionConfig) {
    if (this.redis) {
      this.redis.disconnect();
    }
    this.currentDb = config.db || 0;
    const options: any = {
      host: config.host,
      port: config.port,
      db: this.currentDb,
      retryStrategy: (times: number) => {
        if (times > 3) return null;
        return Math.min(times * 200, 2000);
      },
      maxRetriesPerRequest: 3,
      lazyConnect: true,
    };
    if (config.password) options.password = decryptPassword(config.password);
    if (config.username) options.username = config.username;
    if (config.tls) options.tls = {};
    this.redis = new Redis(options);
    this.redis.connect().catch((err: any) => console.error("[Redis] Connection error:", err.message));
    this.redis.on("error", (err: any) => console.error("[Redis] Error:", err.message));
    this.redis.on("connect", () => console.error(`[Redis] Connected to ${config.host}:${config.port}/${this.currentDb}`));
  }

  public switchConnection(config: RedisConnectionConfig) {
    this.connect(config);
  }

  public getTools() {
    return this.getToolDefinitions();
  }

  private setupToolHandlers() {
    this.server.setRequestHandler(ListToolsRequestSchema, async () => ({
      tools: this.getToolDefinitions(),
    }));

    this.server.setRequestHandler(CallToolRequestSchema, async (request) => {
      const txId = randomUUID();
      const { name, arguments: args } = request.params;
      console.error(`[Tool Call] ${name} (${txId})`, args ? JSON.stringify(args).substring(0, 200) : "");
      try {
        return await this.handleToolCall(name, args || {});
      } catch (error: any) {
        if (error instanceof McpError) throw error;
        return this.errorResponse(error.message || "Unknown error");
      }
    });
  }

  private getToolDefinitions() {
    return [
      {
        name: "execute_command",
        description: "Execute any Redis command. For dangerous commands (FLUSHALL, SHUTDOWN, etc.), the command blacklist will be checked.",
        inputSchema: {
          type: "object",
          properties: {
            command: { type: "string", description: "Redis command to execute (e.g., 'GET key', 'HSET hash field value')" },
          },
          required: ["command"],
        },
      },
      {
        name: "run_redis_query",
        description: "Execute read-only Redis commands (GET, HGET, LRANGE, SMEMBERS, etc.). Returns the result.",
        inputSchema: {
          type: "object",
          properties: {
            command: { type: "string", description: "Read-only Redis command" },
          },
          required: ["command"],
        },
      },
      {
        name: "list_keys",
        description: "List keys matching a pattern. Use '*' for all keys. Be careful with large databases.",
        inputSchema: {
          type: "object",
          properties: {
            pattern: { type: "string", description: "Pattern to match (default: '*')", default: "*" },
            count: { type: "number", description: "Max number of keys to return (default: 100)", default: 100 },
          },
        },
      },
      {
        name: "get_key_info",
        description: "Get information about a key: type, TTL, encoding, and value.",
        inputSchema: {
          type: "object",
          properties: {
            key: { type: "string", description: "Key name" },
          },
          required: ["key"],
        },
      },
      {
        name: "get_string",
        description: "Get the value of a string key.",
        inputSchema: {
          type: "object",
          properties: { key: { type: "string" } },
          required: ["key"],
        },
      },
      {
        name: "set_string",
        description: "Set the value of a string key. Optionally set expiration.",
        inputSchema: {
          type: "object",
          properties: {
            key: { type: "string" },
            value: { type: "string" },
            ttl: { type: "number", description: "Expiration in seconds (optional)" },
          },
          required: ["key", "value"],
        },
      },
      {
        name: "get_hash",
        description: "Get all fields and values of a hash, or specific fields.",
        inputSchema: {
          type: "object",
          properties: {
            key: { type: "string" },
            fields: { type: "array", items: { type: "string" }, description: "Specific fields to get (optional, returns all if empty)" },
          },
          required: ["key"],
        },
      },
      {
        name: "set_hash",
        description: "Set fields in a hash.",
        inputSchema: {
          type: "object",
          properties: {
            key: { type: "string" },
            data: { type: "object", description: "Object with field-value pairs" },
          },
          required: ["key", "data"],
        },
      },
      {
        name: "get_list",
        description: "Get elements from a list by range.",
        inputSchema: {
          type: "object",
          properties: {
            key: { type: "string" },
            start: { type: "number", description: "Start index (default: 0)", default: 0 },
            stop: { type: "number", description: "Stop index (default: -1, means end)", default: -1 },
          },
          required: ["key"],
        },
      },
      {
        name: "push_list",
        description: "Push elements to a list (left or right).",
        inputSchema: {
          type: "object",
          properties: {
            key: { type: "string" },
            values: { type: "array", items: { type: "string" } },
            direction: { type: "string", enum: ["left", "right"], default: "right" },
          },
          required: ["key", "values"],
        },
      },
      {
        name: "get_set",
        description: "Get all members of a set.",
        inputSchema: {
          type: "object",
          properties: { key: { type: "string" } },
          required: ["key"],
        },
      },
      {
        name: "add_set",
        description: "Add members to a set.",
        inputSchema: {
          type: "object",
          properties: {
            key: { type: "string" },
            members: { type: "array", items: { type: "string" } },
          },
          required: ["key", "members"],
        },
      },
      {
        name: "get_sorted_set",
        description: "Get members from a sorted set by score range or rank.",
        inputSchema: {
          type: "object",
          properties: {
            key: { type: "string" },
            start: { type: "number", description: "Start rank (default: 0)", default: 0 },
            stop: { type: "number", description: "Stop rank (default: -1)", default: -1 },
            withScores: { type: "boolean", description: "Include scores", default: true },
            reverse: { type: "boolean", description: "Reverse order", default: false },
          },
          required: ["key"],
        },
      },
      {
        name: "add_sorted_set",
        description: "Add members with scores to a sorted set.",
        inputSchema: {
          type: "object",
          properties: {
            key: { type: "string" },
            members: { type: "array", items: { type: "object", properties: { value: { type: "string" }, score: { type: "number" } } } },
          },
          required: ["key", "members"],
        },
      },
      {
        name: "delete_key",
        description: "Delete one or more keys.",
        inputSchema: {
          type: "object",
          properties: {
            keys: { type: "array", items: { type: "string" } },
          },
          required: ["keys"],
        },
      },
      {
        name: "rename_key",
        description: "Rename a key.",
        inputSchema: {
          type: "object",
          properties: {
            key: { type: "string" },
            newKey: { type: "string" },
          },
          required: ["key", "newKey"],
        },
      },
      {
        name: "set_ttl",
        description: "Set expiration time for a key.",
        inputSchema: {
          type: "object",
          properties: {
            key: { type: "string" },
            seconds: { type: "number" },
          },
          required: ["key", "seconds"],
        },
      },
      {
        name: "get_ttl",
        description: "Get remaining TTL for a key.",
        inputSchema: {
          type: "object",
          properties: { key: { type: "string" } },
          required: ["key"],
        },
      },
      {
        name: "select_database",
        description: "Select a Redis database (0-15).",
        inputSchema: {
          type: "object",
          properties: {
            db: { type: "number", description: "Database number (0-15)" },
          },
          required: ["db"],
        },
      },
      {
        name: "get_database_size",
        description: "Get the number of keys in the current database.",
        inputSchema: { type: "object", properties: {} },
      },
      {
        name: "get_server_info",
        description: "Get Redis server information (memory, clients, stats, etc.).",
        inputSchema: {
          type: "object",
          properties: {
            section: { type: "string", description: "Specific section (optional): server, memory, clients, stats, etc." },
          },
        },
      },
      {
        name: "get_connection_info",
        description: "Get current Redis connection details.",
        inputSchema: { type: "object", properties: {} },
      },
      {
        name: "list_saved_connections",
        description: "List all saved Redis connections.",
        inputSchema: { type: "object", properties: {} },
      },
      {
        name: "save_connection",
        description: "Save a Redis connection configuration.",
        inputSchema: {
          type: "object",
          properties: {
            name: { type: "string", description: "Connection name" },
            host: { type: "string", description: "Redis host" },
            port: { type: "number", description: "Redis port", default: 6379 },
            password: { type: "string", description: "Redis password (optional)" },
            db: { type: "number", description: "Database number", default: 0 },
            username: { type: "string", description: "Redis username (optional)" },
            tls: { type: "boolean", description: "Use TLS", default: false },
          },
          required: ["name", "host"],
        },
      },
      {
        name: "use_connection",
        description: "Switch to a saved Redis connection.",
        inputSchema: {
          type: "object",
          properties: { name: { type: "string" } },
          required: ["name"],
        },
      },
      {
        name: "delete_connection",
        description: "Delete a saved Redis connection.",
        inputSchema: {
          type: "object",
          properties: { name: { type: "string" } },
          required: ["name"],
        },
      },
      {
        name: "test_connection",
        description: "Test a Redis connection by sending PING.",
        inputSchema: {
          type: "object",
          properties: {
            host: { type: "string" },
            port: { type: "number" },
            password: { type: "string" },
            db: { type: "number" },
            username: { type: "string" },
            tls: { type: "boolean" },
          },
        },
      },
      {
        name: "get_command_blacklist",
        description: "Get the current command blacklist configuration.",
        inputSchema: { type: "object", properties: {} },
      },
      {
        name: "update_command_blacklist",
        description: "Update the command blacklist configuration.",
        inputSchema: {
          type: "object",
          properties: {
            enabled: { type: "boolean" },
            patterns: { type: "array", items: { type: "object", properties: { id: { type: "string" }, pattern: { type: "string" }, description: { type: "string" }, enabled: { type: "boolean" } } } },
          },
        },
      },
      {
        name: "reset_command_blacklist",
        description: "Reset command blacklist to default patterns.",
        inputSchema: { type: "object", properties: {} },
      },
    ];
  }

  private async handleToolCall(name: string, args: Record<string, any>): Promise<any> {
    if (!this.redis) {
      return this.errorResponse("Redis not connected");
    }
    try {
      await this.redis.connect();
    } catch {}

    switch (name) {
      case "execute_command": return await this.handleExecuteCommand(args.command);
      case "run_redis_query": return await this.handleRunRedisQuery(args.command);
      case "list_keys": return await this.handleListKeys(args.pattern, args.count);
      case "get_key_info": return await this.handleGetKeyInfo(args.key);
      case "get_string": return await this.handleGetString(args.key);
      case "set_string": return await this.handleSetString(args.key, args.value, args.ttl);
      case "get_hash": return await this.handleGetHash(args.key, args.fields);
      case "set_hash": return await this.handleSetHash(args.key, args.data);
      case "get_list": return await this.handleGetList(args.key, args.start, args.stop);
      case "push_list": return await this.handlePushList(args.key, args.values, args.direction);
      case "get_set": return await this.handleGetSet(args.key);
      case "add_set": return await this.handleAddSet(args.key, args.members);
      case "get_sorted_set": return await this.handleGetSortedSet(args.key, args.start, args.stop, args.withScores, args.reverse);
      case "add_sorted_set": return await this.handleAddSortedSet(args.key, args.members);
      case "delete_key": return await this.handleDeleteKey(args.keys);
      case "rename_key": return await this.handleRenameKey(args.key, args.newKey);
      case "set_ttl": return await this.handleSetTtl(args.key, args.seconds);
      case "get_ttl": return await this.handleGetTtl(args.key);
      case "select_database": return await this.handleSelectDatabase(args.db);
      case "get_database_size": return await this.handleGetDatabaseSize();
      case "get_server_info": return await this.handleGetServerInfo(args.section);
      case "get_connection_info": return this.handleGetConnectionInfo();
      case "list_saved_connections": return this.handleListSavedConnections();
      case "save_connection": return this.handleSaveConnection(args);
      case "use_connection": return this.handleUseConnection(args.name);
      case "delete_connection": return this.handleDeleteConnection(args.name);
      case "test_connection": return await this.handleTestConnection(args);
      case "get_command_blacklist": return this.handleGetCommandBlacklist();
      case "update_command_blacklist": return this.handleUpdateCommandBlacklist(args);
      case "reset_command_blacklist": return this.handleResetCommandBlacklist();
      default:
        throw new McpError(ErrorCode.MethodNotFound, `Unknown tool: ${name}`);
    }
  }

  // ==================== Command Handlers ====================

  private async handleExecuteCommand(command: string) {
    const blacklistCheck = checkCommandBlacklist(command);
    if (blacklistCheck.blocked) {
      return this.errorResponse(blacklistCheck.reason!);
    }
    const parts = this.parseCommand(command);
    if (parts.length === 0) return this.errorResponse("Empty command");
    const result = await this.redis!.call(...parts);
    return this.successResponse(this.formatResult(result));
  }

  private async handleRunRedisQuery(command: string) {
    const parts = this.parseCommand(command);
    if (parts.length === 0) return this.errorResponse("Empty command");
    const cmd = parts[0].toUpperCase();
    const readOnlyCommands = [
      "GET", "MGET", "HGET", "HGETALL", "HMGET", "HKEYS", "HVALS", "HLEN", "HEXISTS",
      "LINDEX", "LLEN", "LRANGE", "SCARD", "SISMEMBER", "SMEMBERS", "SRANDMEMBER",
      "ZCARD", "ZCOUNT", "ZLEXCOUNT", "ZRANGE", "ZRANGEBYLEX", "ZRANGEBYSCORE",
      "ZRANK", "ZREVRANGE", "ZREVRANGEBYLEX", "ZREVRANGEBYSCORE", "ZREVRANK", "ZSCORE",
      "TYPE", "TTL", "PTTL", "EXISTS", "STRLEN", "GETRANGE", "KEYS", "SCAN",
      "DBSIZE", "INFO", "TIME", "PING", "ECHO", "OBJECT", "RANDOMKEY",
      "SORT", "GEOHASH", "GEOPOS", "GEODIST", "GEORADIUS", "GEORADIUSBYMEMBER",
      "PFCOUNT", "SUBSCRIBE", "PSUBSCRIBE", "COMMAND", "CLIENT", "SLOWLOG",
    ];
    if (!readOnlyCommands.includes(cmd)) {
      return this.errorResponse(`Command '${cmd}' is not a read-only command. Use execute_command for write operations.`);
    }
    const result = await this.redis!.call(...parts);
    return this.successResponse(this.formatResult(result));
  }

  private async handleListKeys(pattern: string = "*", count: number = 100) {
    const keys: string[] = [];
    let cursor = "0";
    do {
      const [newCursor, found] = await this.redis!.scan(cursor, "MATCH", pattern, "COUNT", 100);
      cursor = newCursor;
      keys.push(...found);
      if (keys.length >= count) break;
    } while (cursor !== "0");
    return this.successResponse({
      keys: keys.slice(0, count),
      total: keys.length,
      pattern,
    });
  }

  private async handleGetKeyInfo(key: string) {
    const type = await this.redis!.type(key);
    const ttl = await this.redis!.ttl(key);
    const exists = await this.redis!.exists(key);
    if (!exists) return this.successResponse({ key, exists: false });

    let value: any;
    let length: number | undefined;
    switch (type) {
      case "string":
        value = await this.redis!.get(key);
        length = await this.redis!.strlen(key);
        break;
      case "hash":
        value = await this.redis!.hgetall(key);
        length = await this.redis!.hlen(key);
        break;
      case "list":
        value = await this.redis!.lrange(key, 0, 99);
        length = await this.redis!.llen(key);
        break;
      case "set":
        value = await this.redis!.smembers(key);
        length = await this.redis!.scard(key);
        break;
      case "zset":
        value = await this.redis!.zrange(key, 0, 99, "WITHSCORES");
        length = await this.redis!.zcard(key);
        break;
      default:
        value = null;
    }
    return this.successResponse({
      key,
      type,
      ttl: ttl === -1 ? "no expiry" : ttl === -2 ? "expired" : `${ttl}s`,
      exists: true,
      length,
      value,
    });
  }

  private async handleGetString(key: string) {
    const value = await this.redis!.get(key);
    return this.successResponse({ key, value, type: "string" });
  }

  private async handleSetString(key: string, value: string, ttl?: number) {
    if (ttl) {
      await this.redis!.setex(key, ttl, value);
    } else {
      await this.redis!.set(key, value);
    }
    return this.successResponse({ key, value, ttl: ttl || "no expiry", status: "OK" });
  }

  private async handleGetHash(key: string, fields?: string[]) {
    if (fields && fields.length > 0) {
      const values = await this.redis!.hmget(key, ...fields);
      const result: Record<string, string | null> = {};
      fields.forEach((f, i) => (result[f] = values[i]));
      return this.successResponse({ key, data: result, type: "hash" });
    }
    const data = await this.redis!.hgetall(key);
    return this.successResponse({ key, data, type: "hash" });
  }

  private async handleSetHash(key: string, data: Record<string, string>) {
    await this.redis!.hmset(key, data);
    return this.successResponse({ key, data, status: "OK" });
  }

  private async handleGetList(key: string, start: number = 0, stop: number = -1) {
    const data = await this.redis!.lrange(key, start, stop);
    const length = await this.redis!.llen(key);
    return this.successResponse({ key, data, length, type: "list" });
  }

  private async handlePushList(key: string, values: string[], direction: string = "right") {
    if (direction === "left") {
      await this.redis!.lpush(key, ...values);
    } else {
      await this.redis!.rpush(key, ...values);
    }
    const length = await this.redis!.llen(key);
    return this.successResponse({ key, pushed: values, direction, newLength: length, status: "OK" });
  }

  private async handleGetSet(key: string) {
    const data = await this.redis!.smembers(key);
    const cardinality = await this.redis!.scard(key);
    return this.successResponse({ key, data, cardinality, type: "set" });
  }

  private async handleAddSet(key: string, members: string[]) {
    await this.redis!.sadd(key, ...members);
    const cardinality = await this.redis!.scard(key);
    return this.successResponse({ key, added: members, cardinality, status: "OK" });
  }

  private async handleGetSortedSet(key: string, start: number = 0, stop: number = -1, withScores: boolean = true, reverse: boolean = false) {
    let data: any;
    if (reverse) {
      data = withScores
        ? await this.redis!.zrevrange(key, start, stop, "WITHSCORES")
        : await this.redis!.zrevrange(key, start, stop);
    } else {
      data = withScores
        ? await this.redis!.zrange(key, start, stop, "WITHSCORES")
        : await this.redis!.zrange(key, start, stop);
    }
    const cardinality = await this.redis!.zcard(key);
    return this.successResponse({ key, data, cardinality, type: "zset" });
  }

  private async handleAddSortedSet(key: string, members: { value: string; score: number }[]) {
    const args = members.flatMap((m) => [m.score, m.value]);
    await this.redis!.zadd(key, ...args);
    const cardinality = await this.redis!.zcard(key);
    return this.successResponse({ key, added: members, cardinality, status: "OK" });
  }

  private async handleDeleteKey(keys: string[]) {
    const count = await this.redis!.del(...keys);
    return this.successResponse({ deleted: count, keys, status: "OK" });
  }

  private async handleRenameKey(key: string, newKey: string) {
    await this.redis!.rename(key, newKey);
    return this.successResponse({ oldKey: key, newKey, status: "OK" });
  }

  private async handleSetTtl(key: string, seconds: number) {
    const result = await this.redis!.expire(key, seconds);
    return this.successResponse({ key, seconds, success: result === 1, status: "OK" });
  }

  private async handleGetTtl(key: string) {
    const ttl = await this.redis!.ttl(key);
    return this.successResponse({
      key,
      ttl: ttl === -1 ? "no expiry" : ttl === -2 ? "key does not exist" : `${ttl}s`,
    });
  }

  private async handleSelectDatabase(db: number) {
    if (db < 0 || db > 15) return this.errorResponse("Database number must be between 0 and 15");
    await this.redis!.select(db);
    this.currentDb = db;
    return this.successResponse({ db, status: "OK" });
  }

  private async handleGetDatabaseSize() {
    const size = await this.redis!.dbsize();
    return this.successResponse({ db: this.currentDb, size });
  }

  private async handleGetServerInfo(section?: string) {
    const info = await this.redis!.info(section);
    const parsed: Record<string, any> = {};
    let currentSection = "default";
    for (const line of info.split("\r\n")) {
      if (line.startsWith("# ")) {
        currentSection = line.substring(2).toLowerCase();
        parsed[currentSection] = {};
      } else if (line.includes(":")) {
        const [key, value] = line.split(":");
        if (!parsed[currentSection]) parsed[currentSection] = {};
        parsed[currentSection][key] = value;
      }
    }
    return this.successResponse(parsed);
  }

  private handleGetConnectionInfo() {
    const config = getCurrentConnection();
    return this.successResponse({
      host: config.host,
      port: config.port,
      db: this.currentDb,
      username: config.username || "default",
      tls: config.tls || false,
      name: config.name,
      password: config.password ? "****" : "(none)",
    });
  }

  private handleListSavedConnections() {
    const config = loadConfig();
    return this.successResponse({
      activeConnection: config.activeConnection,
      connections: config.connections.map((c) => ({
        ...c,
        password: c.password ? "****" : "(none)",
      })),
    });
  }

  private handleSaveConnection(args: any) {
    const config = loadConfig();
    const existing = config.connections.findIndex((c) => c.name === args.name);
    const conn: RedisConnectionConfig = {
      name: args.name,
      host: args.host,
      port: args.port || 6379,
      password: args.password ? encryptPassword(args.password) : undefined,
      db: args.db || 0,
      username: args.username,
      tls: args.tls || false,
    };
    if (existing >= 0) {
      config.connections[existing] = conn;
    } else {
      config.connections.push(conn);
    }
    saveConfig(config);
    return this.successResponse({ name: args.name, status: "saved" });
  }

  private handleUseConnection(name: string) {
    const config = loadConfig();
    const conn = config.connections.find((c) => c.name === name);
    if (!conn) return this.errorResponse(`Connection '${name}' not found`);
    config.activeConnection = name;
    saveConfig(config);
    this.switchConnection(conn);
    return this.successResponse({ name, status: "connected" });
  }

  private handleDeleteConnection(name: string) {
    const config = loadConfig();
    const index = config.connections.findIndex((c) => c.name === name);
    if (index < 0) return this.errorResponse(`Connection '${name}' not found`);
    config.connections.splice(index, 1);
    if (config.activeConnection === name) config.activeConnection = null;
    saveConfig(config);
    return this.successResponse({ name, status: "deleted" });
  }

  private async handleTestConnection(args: any) {
    const options: any = {
      host: args.host || "localhost",
      port: args.port || 6379,
      db: args.db || 0,
      lazyConnect: true,
      connectTimeout: 5000,
    };
    if (args.password) options.password = args.password;
    if (args.username) options.username = args.username;
    if (args.tls) options.tls = {};
    const testRedis = new Redis(options);
    try {
      await testRedis.connect();
      const pong = await testRedis.ping();
      const info = await testRedis.info("server");
      const version = info.match(/redis_version:(\S+)/)?.[1] || "unknown";
      await testRedis.quit();
      return this.successResponse({
        status: "connected",
        response: pong,
        redisVersion: version,
        host: args.host || "localhost",
        port: args.port || 6379,
      });
    } catch (error: any) {
      try { await testRedis.quit(); } catch {}
      return this.errorResponse(`Connection failed: ${error.message}`);
    }
  }

  private handleGetCommandBlacklist() {
    return this.successResponse(loadBlacklist());
  }

  private handleUpdateCommandBlacklist(args: any) {
    const config = loadBlacklist();
    if (args.enabled !== undefined) config.enabled = args.enabled;
    if (args.patterns) config.patterns = args.patterns;
    saveBlacklist(config);
    return this.successResponse(config);
  }

  private handleResetCommandBlacklist() {
    const config = { enabled: true, patterns: DEFAULT_BLACKLIST_PATTERNS };
    saveBlacklist(config);
    return this.successResponse(config);
  }

  // ==================== Utilities ====================

  private parseCommand(command: string): string[] {
    const parts: string[] = [];
    let current = "";
    let inQuote = false;
    let quoteChar = "";
    for (let i = 0; i < command.length; i++) {
      const char = command[i];
      if (inQuote) {
        if (char === quoteChar) {
          inQuote = false;
        } else {
          current += char;
        }
      } else if (char === '"' || char === "'") {
        inQuote = true;
        quoteChar = char;
      } else if (char === " " || char === "\t") {
        if (current) {
          parts.push(current);
          current = "";
        }
      } else {
        current += char;
      }
    }
    if (current) parts.push(current);
    return parts;
  }

  private formatResult(result: any): any {
    if (result === null || result === undefined) return null;
    if (result instanceof Buffer) return result.toString();
    if (Array.isArray(result)) return result.map((r) => this.formatResult(r));
    if (typeof result === "object") {
      const formatted: Record<string, any> = {};
      for (const [key, value] of Object.entries(result)) {
        formatted[key] = this.formatResult(value);
      }
      return formatted;
    }
    return result;
  }

  private successResponse(data: any) {
    return { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] };
  }

  private errorResponse(message: string) {
    return { content: [{ type: "text", text: `Error: ${message}` }], isError: true };
  }

  async run() {
    startWebServer(this);
    const transport = new StdioServerTransport();
    await this.server.connect(transport);
    console.error("[Redis MCP Server] Running on stdio");
  }
}

// ==================== Web Server ====================

function startWebServer(mcpServer: RedisServer) {
  const app = express();
  app.use(express.json());

  const PORT = parseInt(process.env.MCP_WEB_PORT || "3457");
  const OPEN_BROWSER = process.env.MCP_OPEN_BROWSER !== "false";

  // Connection management APIs
  app.get("/api/connections", (_req, res) => {
    const config = loadConfig();
    res.json({
      activeConnection: config.activeConnection,
      connections: config.connections.map((c) => ({
        ...c,
        password: c.password ? "****" : "(none)",
      })),
    });
  });

  app.post("/api/connections", (req, res) => {
    const { name, host, port, password, db, username, tls } = req.body;
    if (!name || !host) return res.status(400).json({ error: "name and host are required" });
    const config = loadConfig();
    const existing = config.connections.findIndex((c) => c.name === name);
    const conn: RedisConnectionConfig = {
      name,
      host,
      port: port || 6379,
      password: password ? encryptPassword(password) : undefined,
      db: db || 0,
      username,
      tls: tls || false,
    };
    if (existing >= 0) {
      config.connections[existing] = conn;
    } else {
      config.connections.push(conn);
    }
    saveConfig(config);
    res.json({ status: "saved", name });
  });

  app.delete("/api/connections/:name", (req, res) => {
    const config = loadConfig();
    const index = config.connections.findIndex((c) => c.name === req.params.name);
    if (index < 0) return res.status(404).json({ error: "Connection not found" });
    config.connections.splice(index, 1);
    if (config.activeConnection === req.params.name) config.activeConnection = null;
    saveConfig(config);
    res.json({ status: "deleted" });
  });

  app.post("/api/connections/:name/activate", (req, res) => {
    const config = loadConfig();
    const conn = config.connections.find((c) => c.name === req.params.name);
    if (!conn) return res.status(404).json({ error: "Connection not found" });
    config.activeConnection = req.params.name;
    saveConfig(config);
    mcpServer.switchConnection(conn);
    res.json({ status: "connected", name: req.params.name });
  });

  app.post("/api/connections/test", async (req, res) => {
    const { host, port, password, db, username, tls } = req.body;
    const options: any = {
      host: host || "localhost",
      port: port || 6379,
      db: db || 0,
      lazyConnect: true,
      connectTimeout: 5000,
    };
    if (password) options.password = password;
    if (username) options.username = username;
    if (tls) options.tls = {};
    const testRedis = new Redis(options);
    try {
      await testRedis.connect();
      const pong = await testRedis.ping();
      const info = await testRedis.info("server");
      const version = info.match(/redis_version:(\S+)/)?.[1] || "unknown";
      await testRedis.quit();
      res.json({ status: "connected", response: pong, redisVersion: version });
    } catch (error: any) {
      try { await testRedis.quit(); } catch {}
      res.status(500).json({ error: `Connection failed: ${error.message}` });
    }
  });

  // Tools API
  app.get("/api/tools", (_req, res) => {
    res.json(mcpServer.getTools());
  });

  // Blacklist management APIs
  app.get("/api/blacklist", (_req, res) => {
    res.json(loadBlacklist());
  });

  app.put("/api/blacklist", (req, res) => {
    const config = req.body;
    saveBlacklist(config);
    res.json(config);
  });

  app.post("/api/blacklist/patterns", (req, res) => {
    const config = loadBlacklist();
    const pattern = { ...req.body, id: Date.now().toString() };
    config.patterns.push(pattern);
    saveBlacklist(config);
    res.json(pattern);
  });

  app.put("/api/blacklist/patterns/:id", (req, res) => {
    const config = loadBlacklist();
    const index = config.patterns.findIndex((p) => p.id === req.params.id);
    if (index < 0) return res.status(404).json({ error: "Pattern not found" });
    config.patterns[index] = { ...config.patterns[index], ...req.body };
    saveBlacklist(config);
    res.json(config.patterns[index]);
  });

  app.delete("/api/blacklist/patterns/:id", (req, res) => {
    const config = loadBlacklist();
    config.patterns = config.patterns.filter((p) => p.id !== req.params.id);
    saveBlacklist(config);
    res.json({ status: "deleted" });
  });

  app.post("/api/blacklist/reset", (_req, res) => {
    const config = { enabled: true, patterns: DEFAULT_BLACKLIST_PATTERNS };
    saveBlacklist(config);
    res.json(config);
  });

  app.post("/api/blacklist/test", (req, res) => {
    const { command } = req.body;
    const result = checkCommandBlacklist(command);
    res.json(result);
  });

  // Serve HTML UI
  app.get("/", (_req, res) => {
    res.send(getHtmlPage());
  });

  const server = app.listen(PORT, () => {
    console.error(`[Web UI] Running on http://localhost:${PORT}`);
    if (OPEN_BROWSER) {
      openBrowser(PORT);
    }
  });

  server.on("error", (err: any) => {
    if (err.code === "EADDRINUSE") {
      console.error(`[Web UI] Port ${PORT} is already in use. Set MCP_WEB_PORT to use a different port.`);
    } else {
      console.error(`[Web UI] Error:`, err.message);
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
  exec(cmd, () => {});
}

// ==================== HTML UI ====================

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
.grid { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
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
</style>
</head>
<body>
<div class="lang-switch">
<select id="lang" onchange="switchLang(this.value)">
<option value="en">EN</option>
<option value="cn" selected>中文</option>
</select>
</div>
<div class="container">
<div class="header">
<h1><span class="redis-dot"></span>Redis MCP Server</h1>
<div class="status-pill disconnected" id="statusBar">
<span class="dot"></span><span id="statusText">连接中...</span>
</div>
</div>

<div class="tabs">
<button class="tab active" onclick="switchTab('connections')">连接管理</button>
<button class="tab" onclick="switchTab('blacklist')">命令黑名单</button>
<button class="tab" onclick="switchTab('query')">查询测试</button>
<button class="tab" onclick="switchTab('tools')">工具列表</button>
</div>

<div id="connections-tab" class="tab-content">
<div class="grid">
<div class="card">
<h2 id="addConnTitle">添加连接</h2>
<form id="connForm">
<div class="form-group"><label>名称</label><input name="name" placeholder="my-redis" required></div>
<div class="form-group"><label>主机</label><input name="host" value="127.0.0.1" required></div>
<div class="form-group"><label>端口</label><input name="port" type="number" value="6379"></div>
<div class="form-group"><label>用户名</label><input name="username" placeholder="留空使用默认"></div>
<div class="form-group"><label>密码</label><input name="password" type="password" placeholder="无密码请留空"></div>
<div class="form-group"><label>数据库</label><input name="db" type="number" value="0" min="0" max="15"></div>
<div class="form-group">
<label class="checkbox-label"><input name="tls" type="checkbox">使用 TLS 加密连接</label>
</div>
<div class="btn-row">
<button type="button" class="btn btn-secondary" onclick="testConn()">测试连接</button>
<button type="submit" class="btn btn-primary">保存</button>
<button type="button" class="btn btn-secondary" onclick="resetForm()">清空</button>
</div>
</form>
</div>
<div class="card">
<h2 id="savedConnTitle">已保存连接</h2>
<div id="connList" class="conn-list"></div>
</div>
</div>
</div>

<div id="blacklist-tab" class="tab-content" style="display:none">
<div class="card">
<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:20px">
<h2 id="blacklistTitle">命令黑名单</h2>
<div style="display:flex;align-items:center;gap:14px">
<label class="checkbox-label" style="margin:0"><input type="checkbox" id="blacklistEnabled" onchange="toggleBlacklist()">启用</label>
<button class="btn btn-secondary btn-sm" onclick="resetBlacklist()">重置默认</button>
</div>
</div>
<div id="blacklistPatterns"></div>
<div class="add-pattern-form">
<input id="newPattern" placeholder="正则表达式，如 ^FLUSHALL$">
<input id="newPatternDesc" placeholder="规则描述">
<button class="btn btn-primary btn-sm" onclick="addPattern()">添加</button>
</div>
<div class="test-box">
<h3>测试命令</h3>
<div class="test-input-row">
<input id="testCommand" placeholder="输入命令测试是否被拦截...">
<button class="btn btn-primary btn-sm" onclick="testBlacklistCommand()">测试</button>
</div>
<div id="testResult" class="test-result" style="display:none"></div>
</div>
</div>
</div>

<div id="query-tab" class="tab-content" style="display:none">
<div class="card">
<h2 id="queryTitle">查询测试器</h2>
<div class="form-group" style="margin-top:4px">
<label>命令</label>
<textarea id="queryInput" rows="3" placeholder="GET mykey&#10;HGETALL myhash&#10;LRANGE mylist 0 -1" style="resize:vertical;font-family:'SF Mono','Fira Code',monospace"></textarea>
</div>
<button class="btn btn-primary" onclick="executeQuery()">执行</button>
<div id="queryResult" class="test-result" style="display:none;margin-top:16px"></div>
</div>
</div>

<div id="tools-tab" class="tab-content" style="display:none">
<div class="card">
<h2 id="toolsTitle">MCP 工具列表</h2>
<p id="toolsDesc" style="color:var(--text-muted);font-size:13px;margin-bottom:20px">以下是 Redis MCP Server 提供的所有工具，AI 助手可通过这些工具操作 Redis。</p>
<div id="toolsList"></div>
</div>
</div>
</div>

<script>
const API = '';
let currentLang = localStorage.getItem('redis-mcp-lang') || 'cn';

const i18n = {
  en: {
    connecting: 'Connecting...', connected: 'Connected', disconnected: 'Disconnected',
    addConn: 'Add Connection', savedConn: 'Saved Connections',
    name: 'Name', host: 'Host', port: 'Port', username: 'Username', password: 'Password',
    database: 'Database (0-15)', useTls: 'Use TLS', test: 'Test Connection', save: 'Save', reset: 'Clear',
    activate: 'Use', delete: 'Delete', blacklistTitle: 'Command Blacklist',
    enableBlacklist: 'Enable', resetDefault: 'Reset Default',
    addRule: 'Add', pattern: 'Regex pattern', description: 'Description',
    testCommand: 'Test Command', enterCommand: 'Enter command to test...',
    queryTitle: 'Query Tester', command: 'Command',
    enterQuery: 'GET mykey\\nHGETALL myhash',
    execute: 'Execute', blocked: 'Blocked', allowed: 'Allowed',
    confirmDelete: 'Delete connection?', confirmReset: 'Reset blacklist to default?',
    connectedMsg: 'Connected! Redis', failed: 'Failed:',
    testFailed: 'Test failed:', emptyPattern: 'Please enter pattern and description',
    executing: 'Executing...', useMcp: 'Use MCP tools to execute queries.',
    noConns: 'No saved connections',
    toolsTitle: 'MCP Tools',
    toolsDesc: 'All tools provided by Redis MCP Server. AI assistants can use these to operate Redis.',
    read: 'Read', write: 'Write', admin: 'Admin'
  },
  cn: {
    connecting: '连接中...', connected: '已连接', disconnected: '未连接',
    addConn: '添加连接', savedConn: '已保存连接',
    name: '名称', host: '主机', port: '端口', username: '用户名', password: '密码',
    database: '数据库 (0-15)', useTls: '使用 TLS', test: '测试连接', save: '保存', reset: '清空',
    activate: '使用', delete: '删除', blacklistTitle: '命令黑名单',
    enableBlacklist: '启用', resetDefault: '重置默认',
    addRule: '添加', pattern: '正则表达式', description: '规则描述',
    testCommand: '测试命令', enterCommand: '输入命令测试是否被拦截...',
    queryTitle: '查询测试器', command: '命令',
    enterQuery: 'GET mykey\\nHGETALL myhash',
    execute: '执行', blocked: '已拦截', allowed: '已放行',
    confirmDelete: '确定删除此连接？', confirmReset: '确定重置黑名单为默认？',
    connectedMsg: '连接成功！Redis', failed: '失败：',
    testFailed: '测试失败：', emptyPattern: '请输入正则表达式和描述',
    executing: '执行中...', useMcp: '请使用 MCP 工具执行查询。',
    noConns: '暂无保存的连接',
    toolsTitle: 'MCP 工具列表',
    toolsDesc: '以下是 Redis MCP Server 提供的所有工具，AI 助手可通过这些工具操作 Redis。',
    read: '只读', write: '写入', admin: '管理'
  }
};

function t(key) { return i18n[currentLang][key] || key; }

function switchLang(lang) {
  currentLang = lang;
  localStorage.setItem('redis-mcp-lang', lang);
  applyTranslations();
}

function applyTranslations() {
  const $ = id => document.getElementById(id);
  // Status
  const statusText = $('statusText');
  if (statusText) statusText.textContent = t('connecting');
  // Titles
  if ($('addConnTitle')) $('addConnTitle').textContent = t('addConn');
  if ($('savedConnTitle')) $('savedConnTitle').textContent = t('savedConn');
  if ($('blacklistTitle')) $('blacklistTitle').textContent = t('blacklistTitle');
  if ($('queryTitle')) $('queryTitle').textContent = t('queryTitle');
  if ($('toolsTitle')) $('toolsTitle').textContent = t('toolsTitle');
  if ($('toolsDesc')) $('toolsDesc').textContent = t('toolsDesc');
  // Tabs
  const tabs = document.querySelectorAll('.tab');
  const tabTexts = currentLang === 'cn'
    ? ['连接管理', '命令黑名单', '查询测试', '工具列表']
    : ['Connections', 'Blacklist', 'Query', 'Tools'];
  tabs.forEach((tab, i) => { if (tabTexts[i]) tab.textContent = tabTexts[i]; });
  // Form labels
  const labels = document.querySelectorAll('#connForm .form-group label');
  const labelTexts = [t('name'), t('host'), t('port'), t('username'), t('password'), t('database')];
  labels.forEach((label, i) => {
    if (i < labelTexts.length && !label.classList.contains('checkbox-label'))
      label.textContent = labelTexts[i];
  });
  // Checkbox label
  const cbLabel = document.querySelector('#connForm .checkbox-label');
  if (cbLabel) cbLabel.lastChild.textContent = t('useTls');
  // Buttons
  const connBtns = document.querySelectorAll('#connForm .btn');
  if (connBtns[0]) connBtns[0].textContent = t('test');
  if (connBtns[1]) connBtns[1].textContent = t('save');
  if (connBtns[2]) connBtns[2].textContent = t('reset');
  // Placeholders
  const nameInput = document.querySelector('#connForm input[name="name"]');
  if (nameInput) nameInput.placeholder = currentLang === 'cn' ? 'my-redis' : 'my-redis';
  const usernameInput = document.querySelector('#connForm input[name="username"]');
  if (usernameInput) usernameInput.placeholder = currentLang === 'cn' ? '留空使用默认' : 'Leave empty for default';
  const passwordInput = document.querySelector('#connForm input[name="password"]');
  if (passwordInput) passwordInput.placeholder = currentLang === 'cn' ? '无密码请留空' : 'Leave empty if none';
  // Blacklist
  if ($('blacklistEnabled')) {
    const lbl = $('blacklistEnabled').closest('label');
    if (lbl) lbl.lastChild.textContent = t('enableBlacklist');
  }
  const resetBtn = document.querySelector('.test-box')?.parentElement?.querySelector('.btn-secondary');
  if (resetBtn) resetBtn.textContent = t('resetDefault');
  const testH3 = document.querySelector('.test-box h3');
  if (testH3) testH3.textContent = t('testCommand');
  if ($('testCommand')) $('testCommand').placeholder = t('enterCommand');
  if ($('newPattern')) $('newPattern').placeholder = t('pattern');
  if ($('newPatternDesc')) $('newPatternDesc').placeholder = t('description');
  // Add button
  const addBtn = document.querySelector('.add-pattern-form .btn');
  if (addBtn) addBtn.textContent = t('addRule');
  // Query
  const queryLabel = document.querySelector('#query-tab label');
  if (queryLabel) queryLabel.textContent = t('command');
  if ($('queryInput')) $('queryInput').placeholder = t('enterQuery');
  const execBtn = document.querySelector('#query-tab .btn');
  if (execBtn) execBtn.textContent = t('execute');
  // Reload
  loadConnections();
  if ($('blacklist-tab') && $('blacklist-tab').style.display !== 'none') loadBlacklist();
}

function switchTab(tab) {
  document.querySelectorAll('.tab-content').forEach(el => el.style.display = 'none');
  document.querySelectorAll('.tab').forEach(el => el.classList.remove('active'));
  document.getElementById(tab + '-tab').style.display = 'block';
  event.target.classList.add('active');
  if (tab === 'blacklist') loadBlacklist();
  if (tab === 'connections') loadConnections();
  if (tab === 'tools') loadTools();
}

async function loadConnections() {
  const res = await fetch(API + '/api/connections');
  const data = await res.json();
  const pill = document.getElementById('statusBar');
  const statusText = document.getElementById('statusText');
  if (data.activeConnection) {
    pill.className = 'status-pill connected';
    statusText.textContent = t('connected') + ' — ' + data.activeConnection;
  } else {
    pill.className = 'status-pill disconnected';
    statusText.textContent = t('disconnected');
  }
  if (data.connections.length === 0) {
    document.getElementById('connList').innerHTML = '<div class="empty-state">' + t('noConns') + '</div>';
    return;
  }
  document.getElementById('connList').innerHTML = data.connections.map(c =>
    '<div class="conn-item ' + (c.name === data.activeConnection ? 'active' : '') + '">' +
    '<div class="conn-info"><h3>' + c.name + '</h3><p>' + c.host + ':' + c.port + ' · db=' + c.db + '</p></div>' +
    '<div class="conn-actions">' +
    '<button class="btn btn-success btn-sm" onclick="activateConn(\\'' + c.name + '\\')">' + t('activate') + '</button>' +
    '<button class="btn btn-danger btn-sm" onclick="deleteConn(\\'' + c.name + '\\')">' + t('delete') + '</button>' +
    '</div></div>'
  ).join('');
}

async function activateConn(name) {
  await fetch(API + '/api/connections/' + name + '/activate', { method: 'POST' });
  loadConnections();
}

async function deleteConn(name) {
  if (!confirm(t('confirmDelete'))) return;
  await fetch(API + '/api/connections/' + name, { method: 'DELETE' });
  loadConnections();
}

document.getElementById('connForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const fd = new FormData(e.target);
  const data = Object.fromEntries(fd);
  data.port = parseInt(data.port) || 6379;
  data.db = parseInt(data.db) || 0;
  data.tls = fd.has('tls');
  await fetch(API + '/api/connections', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(data) });
  e.target.reset();
  loadConnections();
});

async function testConn() {
  const fd = new FormData(document.getElementById('connForm'));
  const data = Object.fromEntries(fd);
  data.port = parseInt(data.port) || 6379;
  data.db = parseInt(data.db) || 0;
  data.tls = fd.has('tls');
  try {
    const res = await fetch(API + '/api/connections/test', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(data) });
    const result = await res.json();
    alert(result.status === 'connected' ? t('connectedMsg') + ' ' + result.redisVersion : t('failed') + ' ' + result.error);
  } catch (e) { alert(t('testFailed') + ' ' + e.message); }
}

function resetForm() { document.getElementById('connForm').reset(); }

async function loadBlacklist() {
  const res = await fetch(API + '/api/blacklist');
  const data = await res.json();
  document.getElementById('blacklistEnabled').checked = data.enabled;
  document.getElementById('blacklistPatterns').innerHTML = data.patterns.map((p, i) =>
    '<div class="blacklist-pattern" style="animation-delay:' + (i * 0.04) + 's">' +
    '<input type="checkbox" ' + (p.enabled ? 'checked' : '') + ' onchange="togglePattern(\\'' + p.id + '\\', this.checked)">' +
    '<div class="pattern-text"><code>' + p.pattern + '</code><div class="pattern-desc">' + p.description + '</div></div>' +
    '<button class="btn btn-danger btn-sm" onclick="deletePattern(\\'' + p.id + '\\')">×</button>' +
    '</div>'
  ).join('');
}

async function addPattern() {
  const pattern = document.getElementById('newPattern').value.trim();
  const desc = document.getElementById('newPatternDesc').value.trim();
  if (!pattern || !desc) { alert(t('emptyPattern')); return; }
  await fetch(API + '/api/blacklist/patterns', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ pattern, description: desc, enabled: true })
  });
  document.getElementById('newPattern').value = '';
  document.getElementById('newPatternDesc').value = '';
  loadBlacklist();
}

async function toggleBlacklist() {
  const enabled = document.getElementById('blacklistEnabled').checked;
  await fetch(API + '/api/blacklist', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ enabled }) });
}

async function togglePattern(id, enabled) {
  await fetch(API + '/api/blacklist/patterns/' + id, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ enabled }) });
}

async function deletePattern(id) {
  await fetch(API + '/api/blacklist/patterns/' + id, { method: 'DELETE' });
  loadBlacklist();
}

async function resetBlacklist() {
  if (!confirm(t('confirmReset'))) return;
  await fetch(API + '/api/blacklist/reset', { method: 'POST' });
  loadBlacklist();
}

async function testBlacklistCommand() {
  const command = document.getElementById('testCommand').value;
  const res = await fetch(API + '/api/blacklist/test', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ command }) });
  const result = await res.json();
  const el = document.getElementById('testResult');
  el.style.display = 'block';
  el.innerHTML = result.blocked
    ? '<span style="color:#f87171">🚫 ' + t('blocked') + ': ' + result.reason + '</span>'
    : '<span style="color:#4ade80">✅ ' + t('allowed') + '</span>';
}

async function executeQuery() {
  const command = document.getElementById('queryInput').value;
  if (!command) return;
  const el = document.getElementById('queryResult');
  el.style.display = 'block';
  el.innerHTML = t('executing');
  try {
    const res = await fetch(API + '/api/connections/test', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ host: 'localhost', port: 6379 }) });
    const result = await res.json();
    el.innerHTML = result.status === 'connected'
      ? '✅ ' + t('connectedMsg') + ' ' + result.redisVersion + '\\n\\n' + t('useMcp')
      : '❌ ' + t('failed') + ' ' + (result.error || 'Unknown');
  } catch (e) {
    el.innerHTML = '<span style="color:#f87171">❌ ' + t('testFailed') + ' ' + e.message + '</span>';
  }
}

const toolGroups = {
  'Query': ['run_redis_query', 'list_keys', 'get_key_info', 'get_string', 'get_hash', 'get_list', 'get_set', 'get_sorted_set', 'get_ttl', 'get_database_size', 'get_server_info'],
  'Write': ['execute_command', 'set_string', 'set_hash', 'push_list', 'add_set', 'add_sorted_set', 'delete_key', 'rename_key', 'set_ttl'],
  'Database': ['select_database'],
  'Connection': ['get_connection_info', 'list_saved_connections', 'save_connection', 'use_connection', 'delete_connection', 'test_connection'],
  'Blacklist': ['get_command_blacklist', 'update_command_blacklist', 'reset_command_blacklist']
};

function getToolCategory(name) {
  for (const [group, tools] of Object.entries(toolGroups)) {
    if (tools.includes(name)) return group;
  }
  return 'Other';
}

function getToolBadge(name) {
  const cat = getToolCategory(name);
  if (cat === 'Query') return { cls: 'tool-badge-read', text: t('read') };
  if (cat === 'Write') return { cls: 'tool-badge-write', text: t('write') };
  return { cls: 'tool-badge-admin', text: t('admin') };
}

function formatParams(tool) {
  const props = tool.inputSchema?.properties || {};
  const required = tool.inputSchema?.required || [];
  return Object.entries(props).map(([name, prop]) => {
    const isReq = required.includes(name);
    return '<span class="tool-param' + (isReq ? ' required' : '') + '">' + name + (isReq ? '*' : '') + '</span>';
  }).join('');
}

async function loadTools() {
  const res = await fetch(API + '/api/tools');
  const tools = await res.json();
  const el = document.getElementById('toolsList');
  const groups = {};
  tools.forEach(tool => {
    const cat = getToolCategory(tool.name);
    if (!groups[cat]) groups[cat] = [];
    groups[cat].push(tool);
  });
  const groupOrder = ['Query', 'Write', 'Database', 'Connection', 'Blacklist'];
  let html = '';
  let idx = 0;
  for (const group of groupOrder) {
    if (!groups[group]) continue;
    html += '<div class="tool-group-title">' + group + ' (' + groups[group].length + ')</div><div class="tools-grid">';
    for (const tool of groups[group]) {
      const badge = getToolBadge(tool.name);
      const params = formatParams(tool);
      html += '<div class="tool-card" style="animation-delay:' + (idx * 0.03) + 's">' +
        '<div class="tool-header">' +
        '<span class="tool-name">' + tool.name + '</span>' +
        '<span class="tool-badge ' + badge.cls + '">' + badge.text + '</span>' +
        '</div>' +
        '<div class="tool-desc">' + tool.description + '</div>' +
        (params ? '<div class="tool-params">' + params + '</div>' : '') +
        '</div>';
      idx++;
    }
    html += '</div>';
  }
  el.innerHTML = html;
}

applyTranslations();
loadConnections();
</script>
</body>
</html>`;
}

// ==================== Start ====================

const server = new RedisServer();
server.run().catch(console.error);
