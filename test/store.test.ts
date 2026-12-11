import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { KvNamespace, MemoryKvStore } from "../src/store.js";

describe("MemoryKvStore", () => {
  it("stores, reads, deletes, and atomically takes values", () => {
    const store = new MemoryKvStore();
    assert.equal(store.get("missing"), undefined);

    store.set("a", "1");
    assert.equal(store.get("a"), "1");
    assert.equal(store.take("a"), "1");
    assert.equal(store.get("a"), undefined);
    assert.equal(store.take("a"), undefined);

    store.set("b", "2");
    store.delete("b");
    assert.equal(store.get("b"), undefined);
  });

  it("expires entries based on ttlMs and supports no-expiry when ttlMs is undefined", () => {
    let currentTime = 1_000_000;
    const store = new MemoryKvStore({ now: () => currentTime });

    store.set("short", "val", 5_000);
    store.set("forever", "always");

    currentTime += 4_999;
    assert.equal(store.get("short"), "val");
    assert.equal(store.get("forever"), "always");

    currentTime += 1;
    assert.equal(store.get("short"), undefined);
    assert.equal(store.get("forever"), "always");
  });

  it("ignores or deletes entries with non-positive ttlMs and rejects NaN", () => {
    const store = new MemoryKvStore();
    store.set("k", "v");
    store.set("k", "v2", 0);
    assert.equal(store.get("k"), undefined);

    store.set("neg", "v", -100);
    assert.equal(store.get("neg"), undefined);

    assert.throws(() => store.set("nan", "v", Number.NaN), RangeError);
  });

  it("sweeps expired entries before evicting the oldest live entry at maxEntries", () => {
    let currentTime = 1_000;
    const store = new MemoryKvStore({ maxEntries: 2, now: () => currentTime });

    store.set("expiring", "v1", 100);
    store.set("live-1", "v2", 10_000);
    assert.equal(store.size, 2);

    // Advance past "expiring" TTL; adding "live-2" should sweep "expiring" rather than evicting "live-1"
    currentTime += 200;
    store.set("live-2", "v3", 10_000);
    assert.equal(store.size, 2);
    assert.equal(store.get("expiring"), undefined);
    assert.equal(store.get("live-1"), "v2");
    assert.equal(store.get("live-2"), "v3");

    // Touching "live-1" refreshes its insertion order so "live-2" becomes oldest
    store.set("live-1", "v2-updated", 10_000);
    store.set("live-3", "v4", 10_000);
    assert.equal(store.size, 2);
    assert.equal(store.get("live-2"), undefined);
    assert.equal(store.get("live-1"), "v2-updated");
    assert.equal(store.get("live-3"), "v4");
  });

  it("rejects non-positive maxEntries", () => {
    assert.throws(() => new MemoryKvStore({ maxEntries: 0 }), RangeError);
    assert.throws(() => new MemoryKvStore({ maxEntries: -1 }), RangeError);
    assert.throws(() => new MemoryKvStore({ maxEntries: 1.5 }), RangeError);
  });
});

describe("KvNamespace", () => {
  it("supports setJson/getJson/takeJson and enforces NaN and non-positive TTL semantics", async () => {
    const store = new MemoryKvStore();
    const ns = new KvNamespace(store, "ns:");

    await ns.setJson("code", "c1", { ok: true }, 10_000);
    assert.deepEqual(await ns.getJson("code", "c1"), { ok: true });
    assert.deepEqual(await ns.takeJson("code", "c1"), { ok: true });
    assert.equal(await ns.getJson("code", "c1"), undefined);

    await assert.rejects(
      () => ns.setJson("code", "nan", { ok: false }, Number.NaN),
      RangeError,
    );
    assert.equal(await ns.getJson("code", "nan"), undefined);

    await ns.setJson("code", "existing", { ok: true });
    await ns.setJson("code", "existing", { ok: false }, 0);
    assert.equal(await ns.getJson("code", "existing"), undefined);

    await ns.setJson("code", "existing2", { ok: true });
    await ns.setJson("code", "existing2", { ok: false }, -50);
    assert.equal(await ns.getJson("code", "existing2"), undefined);
  });
});
