// Canonical length-prefixed encoding (docs/protocol.md §1.1). Byte-for-byte
// the same as internal/enc on the server: the label and every field are
// written as u32be(len) ‖ bytes; integers are 8-byte big-endian fields.

const utf8 = new TextEncoder();

export class Builder {
  private parts: Uint8Array[] = [];

  constructor(label?: string) {
    if (label !== undefined) this.str(label);
  }

  bytes(b: Uint8Array): this {
    const len = new Uint8Array(4);
    new DataView(len.buffer).setUint32(0, b.length);
    this.parts.push(len, b);
    return this;
  }

  str(v: string): this {
    return this.bytes(utf8.encode(v));
  }

  u64(v: number | bigint): this {
    const b = new Uint8Array(8);
    new DataView(b.buffer).setBigUint64(0, BigInt(v));
    return this.bytes(b);
  }

  out(): Uint8Array {
    const n = this.parts.reduce((a, p) => a + p.length, 0);
    const o = new Uint8Array(n);
    let i = 0;
    for (const p of this.parts) {
      o.set(p, i);
      i += p.length;
    }
    return o;
  }
}

export class FormatError extends Error {}

/** Reads fields back. Every read checks bounds; leftovers are an error. */
export class Reader {
  private i = 0;
  private readonly view: DataView;

  constructor(private readonly b: Uint8Array) {
    this.view = new DataView(b.buffer, b.byteOffset, b.byteLength);
  }

  bytes(): Uint8Array {
    if (this.i + 4 > this.b.length) throw new FormatError("truncated");
    const n = this.view.getUint32(this.i);
    this.i += 4;
    if (this.i + n > this.b.length) throw new FormatError("truncated");
    const v = this.b.slice(this.i, this.i + n);
    this.i += n;
    return v;
  }

  str(): string {
    return new TextDecoder("utf-8", { fatal: true }).decode(this.bytes());
  }

  u64(): bigint {
    const v = this.bytes();
    if (v.length !== 8) throw new FormatError("bad integer");
    return new DataView(v.buffer).getBigUint64(0);
  }

  label(want: string): void {
    if (this.str() !== want) throw new FormatError("wrong label");
  }

  end(): void {
    if (this.i !== this.b.length) throw new FormatError("trailing bytes");
  }

  done(): boolean {
    return this.i === this.b.length;
  }
}
