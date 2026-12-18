#!/usr/bin/env node
// Decrypts every $2...$ value in a Huawei config XML and writes a formatted
// <name>_decrypted.xml next to each input.
// Usage: node cli/hw-decrypt.js <config.xml> [more.xml ...]
const fs = require("fs");
const path = require("path");
const { decryptConfigXml, formatXml } = require("../js/hwconf.js");

const files = process.argv.slice(2);
if (!files.length) {
	console.error("Usage: hw-decrypt.js <config.xml> [more.xml ...]");
	process.exit(1);
}

let exitCode = 0;
for (const input of files) {
	try {
		const { xml, ok, failed } = decryptConfigXml(fs.readFileSync(input, "utf8"));
		const { dir, name, ext } = path.parse(input);
		const output = path.join(dir, `${name}_decrypted${ext || ".xml"}`);
		fs.writeFileSync(output, formatXml(xml));
		console.log(`${output}: ${ok} decrypted${failed ? `, ${failed} failed` : ""}`);
	} catch (e) {
		console.error(`${input}: ${e.message}`);
		exitCode = 1;
	}
}
process.exit(exitCode);
