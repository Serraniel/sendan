// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Serraniel and the Sendan contributors

/**
 * What a second content cipher would cost in a browser.
 *
 * `docs/design.md` §2.5 decides against a cipher cascade, and the cost side of
 * that decision was never measured: "doubling the code" was the only figure in
 * evidence. This measures the other side, in the engine that would pay it.
 *
 * Three passes over the same bytes, in 64 KiB records, which is this project's
 * record size (`web/src/crypto/content.ts`):
 *
 *   1. AES-256-GCM once - what the design does today.
 *   2. AES-256-GCM twice under independent keys - the only cascade a browser can
 *      build from native primitives, since WebCrypto exposes no second AEAD
 *      family. Same family twice, so it buys far less than a cascade usually
 *      implies.
 *   3. AES-256-GCM, then a keyed BLAKE3 pass from hash-wasm - a *proxy* for the
 *      per-byte cost of a second layer that is not native. BLAKE3 is not a
 *      cipher; it stands in for "WASM touches every byte again", and it is
 *      deliberately a favourable proxy, because BLAKE3 is faster than any
 *      stream cipher anybody would cascade with.
 *
 * Run it:
 *
 *   cd web && node bench/cascade.bench.ts
 *
 * It uses the system Chromium (or SENDAN_BENCH_BROWSER) rather than a
 * Playwright download, so a measurement costs nothing to set up. The engine is
 * what matters here, not the harness.
 *
 * Not a test. It asserts nothing, lives outside `src`, and is not wired into
 * CI: a throughput number from a shared runner would be noise, and the decision
 * it informs is made once.
 */

import { createServer } from "node:http";
import { chromium } from "@playwright/test";

/** 64 MiB, measured in this project's 64 KiB records. */
const RECORD_SIZE = 65536;
const RECORDS = 1024;

type Result = { name: string; ms: number };

/** The system browser, since what is measured is the engine, not the harness. */
function executablePath(): string {
  return process.env.SENDAN_BENCH_BROWSER ?? "/usr/sbin/chromium";
}

async function main(): Promise<void> {
  const server = createServer((_req, res) => {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end("<!doctype html><meta charset=utf-8><title>bench</title>");
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  const port = typeof address === "object" && address !== null ? address.port : 0;

  const browser = await chromium.launch({ executablePath: executablePath() });
  const page = await browser.newPage();

  // Served from 127.0.0.1 rather than about:blank, because SubtleCrypto exists
  // only in a secure context and a loopback origin is one. This is also the
  // condition the app itself runs under.
  await page.goto(`http://127.0.0.1:${port}/`);

  const blake3 = new URL("../node_modules/hash-wasm/dist/blake3.umd.min.js", import.meta.url)
    .pathname;
  await page.addScriptTag({ path: blake3 });

  const results = (await page.evaluate(
    async ({ recordSize, records }) => {
      const plaintext = new Uint8Array(recordSize);
      crypto.getRandomValues(plaintext);

      const keyOf = async () =>
        crypto.subtle.importKey(
          "raw",
          crypto.getRandomValues(new Uint8Array(32)),
          "AES-GCM",
          false,
          ["encrypt"],
        );
      const first = await keyOf();
      const second = await keyOf();

      // Each record gets its own nonce, as RFC 8188 requires; the counter
      // stands in for the derivation, whose cost is not what is in question.
      const nonce = (n: number) => {
        const iv = new Uint8Array(12);
        new DataView(iv.buffer).setUint32(8, n);
        return iv;
      };

      const seal = (key: CryptoKey, n: number, data: BufferSource) =>
        crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce(n) }, key, data);

      const time = async (fn: () => Promise<void>): Promise<number> => {
        // One untimed pass, so the measurement is of steady state rather than
        // of the first JIT and WASM warm-up.
        await fn();
        const start = performance.now();
        await fn();
        return performance.now() - start;
      };

      const onePass = await time(async () => {
        for (let n = 0; n < records; n++) await seal(first, n, plaintext);
      });

      const twoPasses = await time(async () => {
        for (let n = 0; n < records; n++) {
          const once = await seal(first, n, plaintext);
          await seal(second, n, once);
        }
      });

      // @ts-expect-error - the UMD bundle defines this global.
      const { createBLAKE3 } = window.hashwasm;
      const hasher = await createBLAKE3();
      const wasmProxy = await time(async () => {
        for (let n = 0; n < records; n++) {
          const once = await seal(first, n, plaintext);
          hasher.init();
          hasher.update(new Uint8Array(once));
          hasher.digest("binary");
        }
      });

      return [
        { name: "AES-256-GCM, one pass", ms: onePass },
        { name: "AES-256-GCM twice (no second family in WebCrypto)", ms: twoPasses },
        { name: "AES-256-GCM + BLAKE3 in WASM (proxy for a non-native layer)", ms: wasmProxy },
      ];
    },
    { recordSize: RECORD_SIZE, records: RECORDS },
  )) as Result[];

  const version = browser.version();
  await browser.close();
  server.close();

  const bytes = RECORD_SIZE * RECORDS;
  const mib = bytes / (1024 * 1024);

  console.log(`chromium ${version}, ${mib} MiB in ${RECORDS} records of ${RECORD_SIZE} bytes\n`);
  const baseline = results[0]?.ms ?? 0;
  for (const { name, ms } of results) {
    const mibPerSecond = mib / (ms / 1000);
    const perGiB = 1024 / mibPerSecond;
    console.log(
      `${name}\n` +
        `  ${ms.toFixed(0)} ms  ${mibPerSecond.toFixed(0)} MiB/s  ` +
        `${perGiB.toFixed(1)} s/GiB  ${(ms / baseline).toFixed(2)}x baseline\n`,
    );
  }
}

await main();
