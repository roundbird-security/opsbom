// Copyright 2026 RoundBird Inc.
// SPDX-License-Identifier: AGPL-3.0-only
// Validate a CycloneDX document against the official 1.7 JSON schema with ajv.
// Usage: node tests/validate-cdx.cjs FILE NODE_MODULES_DIR
//   NODE_MODULES_DIR must contain ajv, ajv-formats and @cyclonedx/cyclonedx-library (bundled schemas)
// Prints "CycloneDX 1.7 schema: valid" or up to 20 FAIL lines. Exit: 0 valid, 1 invalid, 2 usage error.
const fs = require('fs');
const path = require('path');
const [file, nm] = process.argv.slice(2);
if (!file || !nm) { console.error('usage: validate-cdx.cjs FILE NODE_MODULES_DIR'); process.exit(2); }
const req = (m) => require(require.resolve(m, { paths: [nm] }));
const Ajv = req('ajv').default || req('ajv');
const addFormats = req('ajv-formats').default || req('ajv-formats');
const schemaDir = path.join(nm, '@cyclonedx/cyclonedx-library/res/schema');
const load = (f) => JSON.parse(fs.readFileSync(path.join(schemaDir, f), 'utf8'));
const ajv = new Ajv({ strict: false, allErrors: true, validateFormats: true });
addFormats(ajv);
ajv.addFormat('iri-reference', true); ajv.addFormat('idn-email', true);
for (const f of ['spdx.SNAPSHOT.schema.json', 'jsf-0.82.SNAPSHOT.schema.json', 'cryptography-defs.SNAPSHOT.schema.json']) {
  // the bom schema refers to siblings by relative path; register them under the URL that path resolves to
  if (fs.existsSync(path.join(schemaDir, f))) ajv.addSchema({ ...load(f), $id: `http://cyclonedx.org/schema/${f}` });
}
const validate = ajv.compile({ ...load('bom-1.7.SNAPSHOT.schema.json'), $id: 'http://cyclonedx.org/schema/bom-1.7.SNAPSHOT.schema.json' });
const doc = JSON.parse(fs.readFileSync(file, 'utf8'));
if (validate(doc)) { console.log('CycloneDX 1.7 schema: valid'); process.exit(0); }
for (const e of validate.errors.slice(0, 20)) console.log(`FAIL ${e.instancePath} ${e.message}`);
process.exit(1);
