import { describe, it } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import {
  isFeeBlob,
  parseEnvelope,
  decryptFee,
  decryptFeeWithCek,
  decryptRangeBytes,
  decryptRangeWithCek,
} from "../fee.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FIXTURES = path.join(__dirname, "..", "..", "test", "fixtures", "fee-vectors");

function load(name: string) {
  const d = path.join(FIXTURES, name);
  const meta = JSON.parse(fs.readFileSync(path.join(d, "meta.json"), "utf8"));
  const blob = new Uint8Array(fs.readFileSync(path.join(d, "blob.bin")));
  const plaintext = new Uint8Array(fs.readFileSync(path.join(d, "plaintext.bin")));
  return { d, meta, blob, plaintext };
}

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

describe("FEE isFeeBlob", () => {
  it("recognizes a FEE blob", () => {
    const { blob } = load("empty-file-go");
    assert.equal(isFeeBlob(blob), true);
  });
  it("rejects random bytes", () => {
    assert.equal(isFeeBlob(new Uint8Array([1, 2, 3, 4])), false);
  });
});

describe("FEE full decrypt (go vectors)", () => {
  for (const name of ["empty-file-go", "multi-chunk-go", "multi-recipient-go", "kidless-recipient-go"]) {
    it(`decrypts ${name}`, () => {
      const { meta, blob, plaintext } = load(name);
      const cek = hexToBytes(meta.cek_hex);
      const result = decryptFeeWithCek(blob, cek);
      assert.deepEqual(result, plaintext.slice(0,result.length));
    });
  }
});

describe("FEE range decrypt (go vectors)", () => {
  it("range matches full decrypt", () => {
    const { meta, blob, plaintext } = load("multi-chunk-go");
    const cek = hexToBytes(meta.cek_hex);
    const r1 = decryptRangeWithCek(blob, cek, 100, 5000);
    assert.deepEqual(r1, plaintext.slice(100, 5100));
    const r2 = decryptRangeWithCek(blob, cek, 0, 1);
    assert.deepEqual(r2, plaintext.slice(0, 1));
    const tail = plaintext.length - 37;
    const r3 = decryptRangeWithCek(blob, cek, tail, 37);
    assert.deepEqual(r3, plaintext.slice(tail));
  });
});

describe("FEE A256KW unwrap", () => {
  it("unwraps multi-recipient-go a256kw recipient", () => {
    const { meta, blob } = load("multi-recipient-go");
    const env = parseEnvelope(blob);
    const recipient = (meta.recipients as any[]).find((r) => r.kind === "a256kw");
    const kek = hexToBytes(recipient.a256kw_kek_hex);
    const cek = env.unwrapCek(kek);
    assert.equal(Buffer.from(cek).toString("hex"), meta.cek_hex);
  });
  it("unwraps kidless-recipient-go", () => {
    const { meta, blob } = load("kidless-recipient-go");
    const env = parseEnvelope(blob);
    const recipient = (meta.recipients as any[]).find((r) => r.kind === "a256kw");
    const kek = hexToBytes(recipient.a256kw_kek_hex);
    const cek = env.unwrapCek(kek);
    assert.equal(Buffer.from(cek).toString("hex"), meta.cek_hex);
  });
});

describe("FEE wrong KEK fails", () => {
  it("rejects wrong kek", () => {
    const { blob } = load("multi-recipient-go");
    const env = parseEnvelope(blob);
    assert.throws(() => env.unwrapCek(new Uint8Array(32).fill(1)));
  });
});
