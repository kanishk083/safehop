import { createRequire } from "node:module";

/** Safehop's own version, from package.json (one directory above both src/ and dist/). */
export const VERSION: string = (createRequire(import.meta.url)("../package.json") as { version: string }).version;
