import { register } from "node:module";
import { createRequire } from "node:module";

if (process.env.SECFOO_SENSOR === "1") {
  register("./lib/esm_loader.mjs", import.meta.url);
  const require = createRequire(import.meta.url);
  const { startFromEnv } = require("./lib/probe");
  startFromEnv();
}
