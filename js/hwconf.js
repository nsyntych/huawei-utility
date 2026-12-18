// Huawei config decryption + XML formatting, shared by the web page and cli/hw-decrypt.js.
(function (root, factory) {
	if (typeof module === "object" && module.exports) {
		module.exports = factory(require("./vendor/crypto-js.min.js"));
	} else {
		Object.assign(root, factory(root.CryptoJS));
	}
})(typeof self !== "undefined" ? self : this, function (CryptoJS) {
	const HW_KEY_HEX = "6fc6e3436a53b6310dc09a475494ac774e7afb21b9e58fc8e58b5660e48e2498";
	const BLOCK_SIZE = 0x14;

	const toHexString = bytes =>
		bytes.reduce((str, byte) => str + byte.toString(16).padStart(2, '0'), '');

	function ascUnvisible(str) {
		const buf = new Uint8Array(str.length);
		for (let i = 0; i < str.length; i++) {
			const c = str.charCodeAt(i);
			buf[i] = c === 0x7e ? 0x1e : c - 0x21;
		}
		return buf;
	}

	// Base-93 groups of 5 chars -> little-endian uint32
	function plainToBin(buffer) {
		if (buffer.length % 5 !== 0) return null;
		const output = new Uint8Array(buffer.length * 4 / 5);
		for (let i = 0, p = 0; i < output.length; i += 4, p += 5) {
			let v = 0, m = 1;
			for (let j = 0; j < 5; j++) { v += m * buffer[p + j]; m *= 0x5D; }
			for (let b = 0; b < 4; b++) output[i + b] = (v >>> (8 * b)) & 0xFF;
		}
		return output;
	}

	/** Decrypts one raw $2...$ value (XML entities already decoded). Returns "" on failure. */
	function decryptHuaweiString(inputStr, keyHex = HW_KEY_HEX) {
		if (!inputStr || typeof inputStr !== "string") return "";
		const s = inputStr.trim();
		if (s.length < 3 || !s.startsWith("$2") || !s.endsWith("$")) return "";

		const unvisible = ascUnvisible(s.substring(2, s.length - 1));
		const blockCount = (unvisible.length / BLOCK_SIZE) >> 0;
		if (blockCount < 2 || unvisible.length !== BLOCK_SIZE * blockCount) return "";

		const iv = plainToBin(unvisible.slice((blockCount - 1) * BLOCK_SIZE));
		const data = plainToBin(unvisible.slice(0, (blockCount - 1) * BLOCK_SIZE));
		if (!iv || !data) return "";

		try {
			const result = CryptoJS.AES.decrypt(toHexString(data), CryptoJS.enc.Hex.parse(keyHex), {
				iv: CryptoJS.enc.Hex.parse(toHexString(iv)),
				mode: CryptoJS.mode.CBC,
				format: CryptoJS.format.Hex
			});
			result.sigBytes = data.length;
			return result.toString(CryptoJS.enc.Utf8).replace(/\0+$/g, "");
		} catch (e) {
			return "";
		}
	}

	function decodeXmlEntities(str) {
		return str.replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
	}

	function encodeXmlEntities(str) {
		return str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&apos;');
	}

	/** Replaces every $2...$ value in the raw XML with its plaintext. */
	function decryptConfigXml(xml) {
		let ok = 0, failed = 0;
		const out = xml.replace(/\$2[^"<\s]+\$/g, match => {
			const dec = decryptHuaweiString(decodeXmlEntities(match));
			if (!dec) { failed++; return match; }
			ok++;
			return encodeXmlEntities(dec);
		});
		return { xml: out, ok, failed };
	}

	/** Pretty-prints XML: one element per line, long tags get one attribute per line. */
	function formatXml(xml, indent = "  ", maxLine = 120) {
		const tokens = xml.match(/<!\[CDATA\[[\s\S]*?\]\]>|<!--[\s\S]*?-->|<\?[\s\S]*?\?>|<!(?:[^>"']|"[^"]*"|'[^']*')*>|<(?:[^>"']|"[^"]*"|'[^']*')*>|[^<]+/g) || [];
		const pad = d => indent.repeat(d);
		const isText = t => t !== undefined && !t.startsWith("<");

		const layoutTag = (tag, depth) => {
			if (pad(depth).length + tag.length <= maxLine) return pad(depth) + tag;
			const m = tag.match(/^<([^\s/>]+)([\s\S]*?)(\/?)>$/);
			const attrs = m && m[2].match(/[^\s=]+\s*=\s*("[^"]*"|'[^']*')/g);
			if (!attrs || attrs.length < 2) return pad(depth) + tag;
			return pad(depth) + "<" + m[1] + "\n" +
				attrs.map(a => pad(depth + 1) + a).join("\n") + (m[3] ? "/>" : ">");
		};

		const out = [];
		let depth = 0;
		for (let i = 0; i < tokens.length; i++) {
			const t = tokens[i];
			if (isText(t)) {
				const txt = t.trim();
				if (txt) out.push(pad(depth) + txt);
			} else if (t.startsWith("</")) {
				depth = Math.max(0, depth - 1);
				out.push(pad(depth) + t);
			} else if (/^<[?!]/.test(t) || t.endsWith("/>")) {
				out.push(layoutTag(t, depth));
			} else if (isText(tokens[i + 1]) && tokens[i + 2] && tokens[i + 2].startsWith("</")) {
				// <Tag>text</Tag> stays on one line
				out.push(layoutTag(t, depth) + tokens[i + 1].trim() + tokens[i + 2]);
				i += 2;
			} else if (tokens[i + 1] && tokens[i + 1].startsWith("</")) {
				out.push(layoutTag(t, depth) + tokens[i + 1]);
				i += 1;
			} else {
				out.push(layoutTag(t, depth));
				depth++;
			}
		}
		return out.join("\n") + "\n";
	}

	return { HW_KEY_HEX, decryptHuaweiString, decodeXmlEntities, encodeXmlEntities, decryptConfigXml, formatXml };
});
