// Copyright 2026 RoundBird Inc.
// SPDX-License-Identifier: AGPL-3.0-only
// Validate results.json files against schema/posture-result.schema.json (JSON Schema 2020-12) with ajv.
// Usage: node tests/validate-result-schema.cjs NODE_MODULES_DIR FILE...
//   NODE_MODULES_DIR must contain ajv. Strict mode (strict: true) also checks the schema itself.
// Prints one summary line, or up to 10 FAIL lines per invalid file. Exit: 0 all valid, 1 any invalid, 2 usage.
const fs = require('fs');
const path = require('path');
const [nm, ...files] = process.argv.slice(2);
if (!nm || files.length === 0) { console.error('usage: validate-result-schema.cjs NODE_MODULES_DIR FILE...'); process.exit(2); }
const Ajv2020 = require(require.resolve('ajv/dist/2020', { paths: [nm] })).default;
const ajv = new Ajv2020({ strict: true, allErrors: true });
const validate = ajv.compile(JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'schema', 'posture-result.schema.json'), 'utf8')));
let bad = 0;
for (const f of files) {
  if (!validate(JSON.parse(fs.readFileSync(f, 'utf8')))) {
    bad++;
    for (const e of validate.errors.slice(0, 10)) console.log(`FAIL ${f} ${e.instancePath} ${e.message}`);
  }
}
if (!bad) console.log(`result schema: ${files.length} files valid`);
process.exit(bad ? 1 : 0);
