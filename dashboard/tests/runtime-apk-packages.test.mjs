import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fetchRuntimeApks } from "../scripts/fetch-runtime-apk-packages.mjs";

const lock = JSON.parse(await readFile(new URL("../runtime-apk-packages.lock.json", import.meta.url), "utf8"));
const packageNames = ["busybox", "busybox-binsh", "ssl_client", "libcrypto3", "libssl3"];

test("runtime APK lock pins the fixed package set for both release architectures", () => {
  assert.equal(lock.schemaVersion, 1);
  assert.equal(lock.repository, "https://dl-cdn.alpinelinux.org/alpine/v3.25/main");
  for (const architecture of ["x64", "arm64"]) {
    assert.deepEqual(lock.architectures[architecture].map((pkg) => pkg.name), packageNames);
    assert.deepEqual(lock.architectures[architecture].map((pkg) => pkg.version), architecture === "x64"
      ? ["1.38.0-r13", "1.38.0-r13", "1.38.0-r13", "3.5.10-r0", "3.5.10-r0"]
      : ["1.38.0-r13", "1.38.0-r13", "1.38.0-r13", "3.5.10-r0", "3.5.10-r0"]);
    for (const pkg of lock.architectures[architecture]) assert.match(pkg.sha256, /^[a-f0-9]{64}$/);
  }
});

test("fetches only the selected architecture and verifies bytes before writing", async () => {
  const bytes = Buffer.from("signed package test input");
  const digest = createHash("sha256").update(bytes).digest("hex");
  const testLock = {
    schemaVersion: 1,
    repository: lock.repository,
    architectures: { x64: [{ name: "busybox", version: "1.38.0-r13", sha256: digest }] },
  };
  const directory = await mkdtemp(path.join(os.tmpdir(), "kordex-apk-test-"));
  try {
    let requestedUrl = "";
    await fetchRuntimeApks(testLock, "x64", directory, async (url) => {
      requestedUrl = url;
      return new Response(bytes);
    });
    assert.equal(requestedUrl, `${lock.repository}/x86_64/busybox-1.38.0-r13.apk`);
    assert.deepEqual(await readFile(path.join(directory, "busybox-1.38.0-r13.apk")), bytes);
    assert.equal(await readFile(path.join(directory, "installed-package-lock.tsv"), "utf8"), "busybox 1.38.0-r13\n");
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("rejects package content that does not match the lock hash", async () => {
  const directory = await mkdtemp(path.join(os.tmpdir(), "kordex-apk-test-"));
  try {
    const testLock = {
      schemaVersion: 1,
      repository: lock.repository,
      architectures: { arm64: [{ name: "busybox", version: "1.38.0-r13", sha256: "0".repeat(64) }] },
    };
    await assert.rejects(
      fetchRuntimeApks(testLock, "arm64", directory, async () => new Response("tampered")),
      /SHA-256 mismatch/,
    );
    await assert.rejects(readFile(path.join(directory, "busybox-1.38.0-r13.apk")), { code: "ENOENT" });
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("rejects unsupported architectures and repository substitutions", async () => {
  await assert.rejects(fetchRuntimeApks(lock, "arm", "/tmp", async () => new Response("unused")), /Unsupported Node architecture/);
  await assert.rejects(
    fetchRuntimeApks({ ...lock, repository: "https://example.invalid" }, "x64", "/tmp", async () => new Response("unused")),
    /Unsupported runtime APK lock/,
  );
});
