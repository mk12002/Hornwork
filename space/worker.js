// Runs the real Hornwork packages in the visitor's browser (Python compiled to WebAssembly).
// Nothing pasted or uploaded leaves the page: this worker only downloads, never uploads.
// Bump HORNWORK on each release.
import { loadPyodide } from "https://cdn.jsdelivr.net/pyodide/v314.0.8/full/pyodide.mjs";

const HORNWORK = "0.4.0";
const PACKAGES = ["hornwork-core", "bartizan", "keepward"].map((p) => `${p}==${HORNWORK}`);
const FUNCTIONS = new Set(["scan_context_text", "audit_agent", "recommend_agent", "scan_model"]);
const EXAMPLES = ["EXAMPLE_SKILL", "EXAMPLE_CLAUDE_MD", "EXAMPLE_TRIFECTA", "EXAMPLE_DEVOPS",
  "EXAMPLE_ASSISTANT", "EXAMPLE_CLEAN"];

async function start() {
  const py = await loadPyodide();
  await py.loadPackage("micropip");
  const micropip = py.pyimport("micropip");
  await micropip.install(PACKAGES);
  const source = await fetch(new URL("./hornwork_demo.py", import.meta.url));
  if (!source.ok) throw new Error(`hornwork_demo.py: HTTP ${source.status}`);
  py.FS.writeFile("/home/pyodide/hornwork_demo.py", await source.text());
  const demo = py.pyimport("hornwork_demo");
  const examples = Object.fromEntries(EXAMPLES.map((name) => [name, demo[name]]));
  postMessage({ type: "ready", examples, maxUpload: demo.MAX_UPLOAD_BYTES });
  return { py, demo };
}

const ready = start();
ready.catch((error) => postMessage({ type: "failed", error: String(error) }));

onmessage = async ({ data: { id, fn, args, file } }) => {
  try {
    const { py, demo } = await ready;
    if (!FUNCTIONS.has(fn)) throw new Error(`unknown function: ${fn}`);
    let result;
    if (file) {
      const dir = `/tmp/upload-${id}`;
      const path = `${dir}/${file.name.replace(/[/\\\0]/g, "_")}`;
      py.FS.mkdir(dir);
      try {
        py.FS.writeFile(path, new Uint8Array(file.bytes));
        result = demo[fn](path).replaceAll(`${dir}/`, "");
      } finally {
        if (py.FS.analyzePath(path).exists) py.FS.unlink(path);
        py.FS.rmdir(dir);
      }
    } else {
      result = demo[fn](...args);
    }
    postMessage({ type: "result", id, result });
  } catch (error) {
    postMessage({ type: "result", id, error: String(error) });
  }
};
