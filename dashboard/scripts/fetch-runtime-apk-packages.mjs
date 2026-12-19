import { createHash } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

const repository = "https://dl-cdn.alpinelinux.org/alpine/v3.25/main";
const alpineArchitecture = { x64: "x86_64", arm64: "aarch64" };

export async function fetchRuntimeApks(lock, nodeArchitecture, outputDirectory, fetcher = fetch) {
  if (lock.schemaVersion !== 1 || lock.repository !== repository) throw new Error("Unsupported runtime APK lock");
  const architecture = alpineArchitecture[nodeArchitecture];
  const packages = lock.architectures[nodeArchitecture];
  if (!architecture || !packages?.length) throw new Error(`Unsupported Node architecture: ${nodeArchitecture}`);
  await mkdir(outputDirectory, { recursive: true });

  for (const pkg of packages) {
    if (!/^[a-z0-9._+-]+$/.test(pkg.name) || !/^[a-zA-Z0-9._+-]+$/.test(pkg.version) || !/^[a-f0-9]{64}$/.test(pkg.sha256)) {
      throw new Error(`Invalid runtime APK lock entry: ${JSON.stringify(pkg)}`);
    }
    const filename = `${pkg.name}-${pkg.version}.apk`;
    const response = await fetcher(`${repository}/${architecture}/${filename}`);
    if (!response.ok) throw new Error(`Could not download ${filename}: HTTP ${response.status}`);
    const bytes = Buffer.from(await response.arrayBuffer());
    const actual = createHash("sha256").update(bytes).digest("hex");
    if (actual !== pkg.sha256) throw new Error(`${filename} SHA-256 mismatch: ${actual}`);
    await writeFile(resolve(outputDirectory, filename), bytes, { flag: "wx" });
    console.log(`${filename} sha256:${actual}`);
  }
  await writeFile(
    resolve(outputDirectory, "installed-package-lock.tsv"),
    packages.map(({ name, version }) => `${name} ${version}`).join("\n") + "\n",
    { flag: "wx" },
  );
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const lock = JSON.parse(await readFile("./runtime-apk-packages.lock.json", "utf8"));
  await fetchRuntimeApks(lock, process.arch, process.cwd());
}
