/**
 * Minimal key-value store contract for persisting OAuth registrations,
 * temporary authorization handshakes, MCP authorization codes, and
 * refresh-token ownership across restarts or multiple instances.
 *
 * `ttlMs` is an optional positive duration in milliseconds (`undefined` means
 * no expiration). Implementing `take` atomically (for example Redis `GETDEL`)
 * prevents concurrent redemption of single-use handshake records and
 * authorization codes across instances.
 */
export interface EzMcpKvStore {
  get(key: string): Promise<string | undefined> | string | undefined;
  set(key: string, value: string, ttlMs?: number): Promise<void> | void;
  delete(key: string): Promise<void> | void;
  take(key: string): Promise<string | undefined> | string | undefined;
}

export interface MemoryKvStoreOptions {
  maxEntries?: number;
  now?: () => number;
}

/**
 * Bounded in-memory `EzMcpKvStore` implementation suitable for single-instance
 * deployments and local development.
 */
export class MemoryKvStore implements EzMcpKvStore {
  private readonly entries = new Map<string, { value: string; expiresAt: number }>();
  private readonly maxEntries: number;
  private readonly now: () => number;

  constructor(options: MemoryKvStoreOptions = {}) {
    const maxEntries = options.maxEntries ?? 10_000;
    if (!Number.isInteger(maxEntries) || maxEntries <= 0) {
      throw new RangeError("MemoryKvStore maxEntries must be a positive integer");
    }
    this.maxEntries = maxEntries;
    this.now = options.now ?? Date.now;
  }

  get size(): number {
    return this.entries.size;
  }

  get(key: string): string | undefined {
    const entry = this.entries.get(key);
    if (!entry) return undefined;
    if (entry.expiresAt <= this.now()) {
      this.entries.delete(key);
      return undefined;
    }
    return entry.value;
  }

  set(key: string, value: string, ttlMs?: number): void {
    if (ttlMs !== undefined && Number.isNaN(ttlMs)) {
      throw new RangeError("MemoryKvStore ttlMs must not be NaN");
    }
    if (ttlMs !== undefined && Number.isFinite(ttlMs) && ttlMs <= 0) {
      this.entries.delete(key);
      return;
    }
    const now = this.now();
    const expiresAt = ttlMs === undefined || !Number.isFinite(ttlMs) ? Infinity : now + ttlMs;

    // Refresh insertion order so oldest-entry eviction targets stalest entries.
    this.entries.delete(key);
    if (this.entries.size >= this.maxEntries) {
      for (const [id, entry] of this.entries) {
        if (entry.expiresAt <= now) {
          this.entries.delete(id);
        }
      }
      if (this.entries.size >= this.maxEntries) {
        const oldestKey = this.entries.keys().next().value;
        if (oldestKey !== undefined) {
          this.entries.delete(oldestKey);
        }
      }
    }
    this.entries.set(key, { value, expiresAt });
  }

  take(key: string): string | undefined {
    const value = this.get(key);
    this.entries.delete(key);
    return value;
  }

  delete(key: string): void {
    this.entries.delete(key);
  }
}

function parseJson<T>(raw: string | undefined): T | undefined {
  if (raw === undefined) return undefined;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return undefined;
  }
}

/**
 * Internal JSON-typed namespace wrapper around an arbitrary `EzMcpKvStore`.
 */
export class KvNamespace {
  constructor(
    private readonly store: EzMcpKvStore,
    private readonly prefix: string,
  ) {}

  private key(kind: string, id: string): string {
    return `${this.prefix}${kind}:${id}`;
  }

  async getJson<T>(kind: string, id: string): Promise<T | undefined> {
    return parseJson<T>(await this.store.get(this.key(kind, id)));
  }

  async setJson<T>(kind: string, id: string, value: T, ttlMs?: number): Promise<void> {
    if (ttlMs !== undefined && Number.isNaN(ttlMs)) {
      throw new RangeError("ttlMs must not be NaN");
    }
    if (ttlMs !== undefined && Number.isFinite(ttlMs) && ttlMs <= 0) {
      await this.store.delete(this.key(kind, id));
      return;
    }
    const effectiveTtl = ttlMs === undefined || !Number.isFinite(ttlMs) ? undefined : ttlMs;
    await this.store.set(this.key(kind, id), JSON.stringify(value), effectiveTtl);
  }

  async takeJson<T>(kind: string, id: string): Promise<T | undefined> {
    return parseJson<T>(await this.store.take(this.key(kind, id)));
  }

  async delete(kind: string, id: string): Promise<void> {
    await this.store.delete(this.key(kind, id));
  }
}
