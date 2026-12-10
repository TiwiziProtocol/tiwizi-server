/**
 * Bounded in-memory token bucket rate limiter.
 * - windowMs: window duration
 * - max: max requests per window per key
 * - maxKeys: bounded state: evict oldest when exceeding
 */
export interface RateLimitOptions {
  readonly windowMs: number;
  readonly max: number;
  readonly maxKeys: number;
}

export class RateLimiter {
  private readonly buckets = new Map<
    string,
    { count: number; resetAt: number }
  >();
  readonly windowMs: number;
  readonly max: number;
  readonly maxKeys: number;

  constructor(opts: RateLimitOptions) {
    if (!Number.isSafeInteger(opts.windowMs) || opts.windowMs <= 0) {
      throw new Error("RateLimiter: windowMs must be a positive safe integer");
    }
    if (!Number.isSafeInteger(opts.max) || opts.max <= 0) {
      throw new Error("RateLimiter: max must be a positive safe integer");
    }
    if (!Number.isSafeInteger(opts.maxKeys) || opts.maxKeys <= 0) {
      throw new Error("RateLimiter: maxKeys must be a positive safe integer");
    }
    this.windowMs = opts.windowMs;
    this.max = opts.max;
    this.maxKeys = opts.maxKeys;
  }

  consume(key: string): {
    allowed: boolean;
    remaining: number;
    resetAt: number;
  } {
    const now = Date.now();
    let entry = this.buckets.get(key);

    if (entry && now >= entry.resetAt) {
      this.buckets.delete(key);
      entry = undefined;
    }

    if (!entry) {
      for (const [k, v] of this.buckets) {
        if (now >= v.resetAt) this.buckets.delete(k);
      }
      if (this.buckets.size >= this.maxKeys) {
        let resetAt = Number.POSITIVE_INFINITY;
        for (const bucket of this.buckets.values()) {
          resetAt = Math.min(resetAt, bucket.resetAt);
        }
        return { allowed: false, remaining: 0, resetAt };
      }
      entry = { count: 0, resetAt: now + this.windowMs };
      this.buckets.set(key, entry);
    }

    if (entry.count >= this.max) {
      return { allowed: false, remaining: 0, resetAt: entry.resetAt };
    }

    entry.count += 1;
    return {
      allowed: true,
      remaining: this.max - entry.count,
      resetAt: entry.resetAt,
    };
  }

  reset(): void {
    this.buckets.clear();
  }

  size(): number {
    return this.buckets.size;
  }
}
