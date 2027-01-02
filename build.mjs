import { build } from "esbuild";
import { readFile, writeFile, mkdir } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const entryFile = path.join(__dirname, "src", "crypto-v2.js");
const templateFile = path.join(__dirname, "src", "index.template.html");
const outDir = path.join(__dirname, "dist");
const outBundle = path.join(outDir, "crypto-v2.bundle.js");
const outHtml = path.join(outDir, "index.html");

async function main() {
  await mkdir(outDir, { recursive: true });

  const result = await build({
    entryPoints: [entryFile],
    bundle: true,
    format: "iife",
    globalName: "KeyLightCryptoV2",
    platform: "browser",
    target: ["es2022"],
    minify: true,
    sourcemap: false,
    write: false,
    legalComments: "inline",
  });

  const bundleCode = result.outputFiles[0].text;
  await writeFile(outBundle, bundleCode, "utf8");
  console.log(`Built ${outBundle} (${Buffer.byteLength(bundleCode, "utf8")} bytes)`);

  try {
    const template = await readFile(templateFile, "utf8");
    const marker = "/* __KEYLIGHT_CRYPTO_V2__ */";
    if (!template.includes(marker)) {
      throw new Error(`Template marker not found: ${marker}`);
    }
    const safeBundleCode = bundleCode.replace(/<\/script/gi, "<\\/script");
    const html = template.replace(marker, () => safeBundleCode);
    await writeFile(outHtml, html, "utf8");
    console.log(`Built ${outHtml} (${Buffer.byteLength(html, "utf8")} bytes)`);
  } catch (err) {
    if (err && err.code === "ENOENT") {
      console.log("src/index.template.html not yet present; skipped HTML injection.");
      return;
    }
    throw err;
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
