// Writing a generated file, or comparing it with the committed one.

import {readFileSync, writeFileSync, mkdirSync} from "node:fs";
import {dirname, join, relative} from "node:path";
import {fileURLToPath} from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");

/** The path of a file in vectors/ at the repository root. */
export const vectorPath = (...parts) => join(root, "vectors", ...parts);

/**
 * Writes `value` as JSON to `path`, or with `check` compares. Returns true
 * if the committed file is what would be written.
 */
export function writeOrCheck(path, value, check, summary = "") {
    const text = JSON.stringify(value, null, 2) + "\n";
    const shown = relative(root, path);
    if (!check) {
        mkdirSync(dirname(path), {recursive: true});
        writeFileSync(path, text);
        console.log(`wrote ${shown}${summary ? ` (${summary})` : ""}`);
        return true;
    }
    let committed = null;
    try {
        committed = readFileSync(path, "utf8");
    } catch {
        // missing file
    }
    const same = committed === text;
    console.log(`${same ? "same     " : "DIFFERENT"} ${shown}`);
    return same;
}
