import { registerHooks } from "node:module";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL, fileURLToPath } from "node:url";

registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier.startsWith(".") && context.parentURL?.startsWith("file:")) {
      const base = path.dirname(fileURLToPath(context.parentURL));
      const candidate = path.resolve(base, specifier);
      if (!fs.existsSync(candidate) && fs.existsSync(candidate + ".ts")) {
        return { url: pathToFileURL(candidate + ".ts").href, shortCircuit: true };
      }
    }
    return nextResolve(specifier, context);
  },
});

const testDir = path.dirname(fileURLToPath(import.meta.url));
const files = fs.readdirSync(testDir).filter((f) => f.endsWith(".test.ts")).sort();
for (const file of files) {
  console.log(`\n--- ${file} ---`);
  await import(pathToFileURL(path.join(testDir, file)).href);
}
