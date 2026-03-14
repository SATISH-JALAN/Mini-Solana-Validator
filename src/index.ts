import express, { Request, Response } from "express";
import crypto from "crypto";
import bs58 from "bs58";
import {
  PublicKey,
  Transaction,
  TransactionInstruction,
} from "@solana/web3.js";
import nacl from "tweetnacl";

// ═══════════════════════════════════════════════════════════════════════════
//  State — in-memory ledger
// ═══════════════════════════════════════════════════════════════════════════

const SYSTEM_PROGRAM = "11111111111111111111111111111111";
const TOKEN_PROGRAM = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const ATA_PROGRAM = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";

interface Account {
  lamports: number;
  owner: string;
  data: Buffer;
  executable: boolean;
}

class Ledger {
  slot = 1;
  blockHeight = 1;
  accounts = new Map<string, Account>();
  blockhashes = new Set<string>();
  signatures = new Map<string, { slot: number }>();

  get(key: string): Account | null {
    return this.accounts.get(key) ?? null;
  }

  ensure(key: string): Account {
    let a = this.accounts.get(key);
    if (!a) {
      a = {
        lamports: 0,
        owner: SYSTEM_PROGRAM,
        data: Buffer.alloc(0),
        executable: false,
      };
      this.accounts.set(key, a);
    }
    return a;
  }

  set(key: string, acc: Account) {
    this.accounts.set(key, acc);
  }
  del(key: string) {
    this.accounts.delete(key);
  }

  newBlockhash(): string {
    const h = bs58.encode(crypto.randomBytes(32));
    this.blockhashes.add(h);
    return h;
  }

  newSignature(): string {
    return bs58.encode(crypto.randomBytes(64));
  }

  recordSig(sig: string) {
    this.signatures.set(sig, { slot: this.slot });
  }

  bumpSlot() {
    this.slot++;
    this.blockHeight++;
  }

  snapshot(keys: Iterable<string>): Map<string, Account | null> {
    const snap = new Map<string, Account | null>();
    for (const k of keys) {
      const a = this.accounts.get(k);
      snap.set(
        k,
        a
          ? {
              lamports: a.lamports,
              owner: a.owner,
              data: Buffer.from(a.data),
              executable: a.executable,
            }
          : null,
      );
    }
    return snap;
  }

  restore(snap: Map<string, Account | null>) {
    for (const [k, v] of snap) {
      if (v) this.accounts.set(k, v);
      else this.accounts.delete(k);
    }
  }
}

const ledger = new Ledger();

function rentExemption(dataSize: number): number {
  return (dataSize + 128) * 6960;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Programs — System, SPL Token, ATA
// ═══════════════════════════════════════════════════════════════════════════

function readMint(buf: Buffer) {
  return {
    mintAuthorityOption: buf.readUInt32LE(0),
    mintAuthority: new PublicKey(buf.subarray(4, 36)).toBase58(),
    supply: Number(buf.readBigUInt64LE(36)),
    decimals: buf[44],
    isInitialized: buf[45] !== 0,
    freezeAuthorityOpt: buf.readUInt32LE(46),
    freezeAuthority: new PublicKey(buf.subarray(50, 82)).toBase58(),
  };
}

function readTokenAccount(buf: Buffer) {
  return {
    mint: new PublicKey(buf.subarray(0, 32)).toBase58(),
    owner: new PublicKey(buf.subarray(32, 64)).toBase58(),
    amount: Number(buf.readBigUInt64LE(64)),
    state: buf[108],
  };
}

function key(ix: TransactionInstruction, i: number): string {
  return ix.keys[i].pubkey.toBase58();
}

function requireAccount(k: string): Account {
  const acc = ledger.get(k);
  if (!acc) throw new Error(`account not found: ${k}`);
  return acc;
}

function requireSigner(signers: Set<string>, k: string, label = "signer") {
  if (!signers.has(k)) throw new Error(`${label} must sign`);
}

function executeInstruction(
  ix: TransactionInstruction,
  signers: Set<string>,
): void {
  const prog = ix.programId.toBase58();
  if (prog === SYSTEM_PROGRAM) return execSystem(ix, signers);
  if (prog === TOKEN_PROGRAM) return execToken(ix, signers);
  if (prog === ATA_PROGRAM) return execAta(ix, signers);
}

// ── System Program ──────────────────────────────────────────────────────

function execSystem(ix: TransactionInstruction, signers: Set<string>) {
  switch (ix.data.readUInt32LE(0)) {
    case 0:
      return sysCreateAccount(ix, signers);
    case 1:
      return sysAssign(ix, signers);
    case 2:
      return sysTransfer(ix, signers);
    case 3:
      return sysCreateAccountWithSeed(ix, signers);
    case 8:
      return sysAllocate(ix, signers);
  }
}

function sysCreateAccount(ix: TransactionInstruction, signers: Set<string>) {
  const lamports = Number(ix.data.readBigUInt64LE(4));
  const space = Number(ix.data.readBigUInt64LE(12));
  const owner = new PublicKey(ix.data.subarray(20, 52)).toBase58();
  const payerKey = key(ix, 0),
    newKey = key(ix, 1);
  requireSigner(signers, payerKey, "payer");
  requireSigner(signers, newKey, "new account");

  const existing = ledger.get(newKey);
  if (existing && (existing.lamports > 0 || existing.data.length > 0))
    throw new Error("account already in use");

  const payer = ledger.ensure(payerKey);
  if (payer.lamports < lamports) throw new Error("insufficient lamports");
  payer.lamports -= lamports;
  ledger.set(newKey, {
    lamports,
    owner,
    data: Buffer.alloc(space),
    executable: false,
  });
}

function sysAssign(ix: TransactionInstruction, signers: Set<string>) {
  const accKey = key(ix, 0);
  requireSigner(signers, accKey, "account");
  ledger.ensure(accKey).owner = new PublicKey(
    ix.data.subarray(4, 36),
  ).toBase58();
}

function sysTransfer(ix: TransactionInstruction, signers: Set<string>) {
  const lamports = Number(ix.data.readBigUInt64LE(4));
  const fromKey = key(ix, 0),
    toKey = key(ix, 1);
  requireSigner(signers, fromKey, "source");
  const src = ledger.ensure(fromKey);
  if (src.lamports < lamports) throw new Error("insufficient lamports");
  src.lamports -= lamports;
  ledger.ensure(toKey).lamports += lamports;
}

function sysCreateAccountWithSeed(
  ix: TransactionInstruction,
  signers: Set<string>,
) {
  const payerKey = key(ix, 0),
    newKey = key(ix, 1);
  requireSigner(signers, payerKey, "payer");

  let off = 4 + 32;
  const seedLen = Number(ix.data.readBigUInt64LE(off));
  off += 8 + seedLen;
  const lamports = Number(ix.data.readBigUInt64LE(off));
  off += 8;
  const space = Number(ix.data.readBigUInt64LE(off));
  off += 8;
  const owner = new PublicKey(ix.data.subarray(off, off + 32)).toBase58();

  const existing = ledger.get(newKey);
  if (existing && (existing.lamports > 0 || existing.data.length > 0))
    throw new Error("account already in use");

  const payer = ledger.ensure(payerKey);
  if (payer.lamports < lamports) throw new Error("insufficient lamports");
  payer.lamports -= lamports;
  ledger.set(newKey, {
    lamports,
    owner,
    data: Buffer.alloc(space),
    executable: false,
  });
}

function sysAllocate(ix: TransactionInstruction, signers: Set<string>) {
  const accKey = key(ix, 0);
  requireSigner(signers, accKey, "account");
  const acc = ledger.ensure(accKey);
  if (acc.data.length === 0)
    acc.data = Buffer.alloc(Number(ix.data.readBigUInt64LE(4)));
}

// ── SPL Token Program ───────────────────────────────────────────────────

function execToken(ix: TransactionInstruction, signers: Set<string>) {
  switch (ix.data[0]) {
    case 0:
    case 20:
      return tokInitMint(ix);
    case 1:
      return tokInitAccount(ix);
    case 3:
      return tokTransfer(ix, signers);
    case 7:
      return tokMintTo(ix, signers);
    case 8:
      return tokBurn(ix, signers);
    case 9:
      return tokCloseAccount(ix, signers);
    case 12:
      return tokTransferChecked(ix, signers);
    case 18:
      return tokInitAccount3(ix);
  }
}

function tokInitMint(ix: TransactionInstruction) {
  const acc = requireAccount(key(ix, 0));
  if (acc.data.length >= 45 && acc.data[45] !== 0)
    throw new Error("already initialized");

  const d = acc.data.length >= 82 ? acc.data : (acc.data = Buffer.alloc(82));
  d.writeUInt32LE(1, 0);
  Buffer.from(ix.data.subarray(2, 34)).copy(d, 4);
  d.writeBigUInt64LE(0n, 36);
  d[44] = ix.data[1];
  d[45] = 1;
  const hasFreeze = ix.data[34] === 1;
  d.writeUInt32LE(hasFreeze ? 1 : 0, 46);
  if (hasFreeze) Buffer.from(ix.data.subarray(35, 67)).copy(d, 50);
  else d.fill(0, 50, 82);
}

function tokInitAccount(ix: TransactionInstruction) {
  writeTokenInit(requireAccount(key(ix, 0)), key(ix, 1), key(ix, 2));
}

function tokInitAccount3(ix: TransactionInstruction) {
  const ownerPk = new PublicKey(ix.data.subarray(1, 33)).toBase58();
  writeTokenInit(requireAccount(key(ix, 0)), key(ix, 1), ownerPk);
}

function writeTokenInit(acc: Account, mintKey: string, ownerKey: string) {
  const d = acc.data.length >= 165 ? acc.data : (acc.data = Buffer.alloc(165));
  new PublicKey(mintKey).toBuffer().copy(d, 0);
  new PublicKey(ownerKey).toBuffer().copy(d, 32);
  d.writeBigUInt64LE(0n, 64);
  d.writeUInt32LE(0, 72);
  d.fill(0, 76, 108);
  d[108] = 1;
  d.writeUInt32LE(0, 109);
  d.writeBigUInt64LE(0n, 113);
  d.writeBigUInt64LE(0n, 121);
  d.writeUInt32LE(0, 129);
  d.fill(0, 133, 165);
}

function tokMintTo(ix: TransactionInstruction, signers: Set<string>) {
  const amount = Number(ix.data.readBigUInt64LE(1));
  const mintKey = key(ix, 0),
    destKey = key(ix, 1),
    authKey = key(ix, 2);
  requireSigner(signers, authKey, "authority");

  const mintAcc = requireAccount(mintKey);
  const mint = readMint(mintAcc.data);
  if (!mint.isInitialized) throw new Error("mint not initialized");
  if (mint.mintAuthority !== authKey) throw new Error("wrong mint authority");

  const destAcc = requireAccount(destKey);
  if (readTokenAccount(destAcc.data).state === 0)
    throw new Error("destination not initialized");

  destAcc.data.writeBigUInt64LE(
    destAcc.data.readBigUInt64LE(64) + BigInt(amount),
    64,
  );
  mintAcc.data.writeBigUInt64LE(BigInt(mint.supply + amount), 36);
}

function doTransfer(
  srcKey: string,
  dstKey: string,
  ownerKey: string,
  amount: number,
  signers: Set<string>,
) {
  requireSigner(signers, ownerKey, "owner");

  const srcAcc = requireAccount(srcKey);
  const src = readTokenAccount(srcAcc.data);
  if (src.state === 0) throw new Error("source not initialized");
  if (src.owner !== ownerKey) throw new Error("wrong owner");
  if (src.amount < amount) throw new Error("insufficient token balance");

  const dstAcc = requireAccount(dstKey);
  if (readTokenAccount(dstAcc.data).state === 0)
    throw new Error("destination not initialized");

  srcAcc.data.writeBigUInt64LE(BigInt(src.amount - amount), 64);
  dstAcc.data.writeBigUInt64LE(
    dstAcc.data.readBigUInt64LE(64) + BigInt(amount),
    64,
  );
}

function tokTransfer(ix: TransactionInstruction, signers: Set<string>) {
  doTransfer(
    key(ix, 0),
    key(ix, 1),
    key(ix, 2),
    Number(ix.data.readBigUInt64LE(1)),
    signers,
  );
}

function tokTransferChecked(ix: TransactionInstruction, signers: Set<string>) {
  const amount = Number(ix.data.readBigUInt64LE(1));
  const decimals = ix.data[9];
  const mintAcc = requireAccount(key(ix, 1));
  if (readMint(mintAcc.data).decimals !== decimals)
    throw new Error("decimals mismatch");
  doTransfer(key(ix, 0), key(ix, 2), key(ix, 3), amount, signers);
}

function tokBurn(ix: TransactionInstruction, signers: Set<string>) {
  const amount = Number(ix.data.readBigUInt64LE(1));
  const tokenKey = key(ix, 0),
    mintKey = key(ix, 1),
    ownerKey = key(ix, 2);
  requireSigner(signers, ownerKey, "owner");

  const tokenAcc = requireAccount(tokenKey);
  const tok = readTokenAccount(tokenAcc.data);
  if (tok.state === 0) throw new Error("account not initialized");
  if (tok.owner !== ownerKey) throw new Error("wrong owner");
  if (tok.amount < amount) throw new Error("insufficient token balance");

  tokenAcc.data.writeBigUInt64LE(BigInt(tok.amount - amount), 64);
  const mintAcc = requireAccount(mintKey);
  mintAcc.data.writeBigUInt64LE(
    mintAcc.data.readBigUInt64LE(36) - BigInt(amount),
    36,
  );
}

function tokCloseAccount(ix: TransactionInstruction, signers: Set<string>) {
  const tokenKey = key(ix, 0),
    destKey = key(ix, 1),
    ownerKey = key(ix, 2);
  requireSigner(signers, ownerKey, "owner");

  const tokenAcc = requireAccount(tokenKey);
  const tok = readTokenAccount(tokenAcc.data);
  if (tok.owner !== ownerKey) throw new Error("wrong owner");
  if (tok.amount !== 0) throw new Error("non-zero balance");

  ledger.ensure(destKey).lamports += tokenAcc.lamports;
  ledger.del(tokenKey);
}

// ── ATA Program ─────────────────────────────────────────────────────────

function execAta(ix: TransactionInstruction, signers: Set<string>) {
  const disc = ix.data.length > 0 ? ix.data[0] : 0;
  const payerKey = key(ix, 0),
    ataKey = key(ix, 1);
  const ownerKey = key(ix, 2),
    mintKey = key(ix, 3);
  requireSigner(signers, payerKey, "payer");

  const [expected] = PublicKey.findProgramAddressSync(
    [
      new PublicKey(ownerKey).toBuffer(),
      new PublicKey(TOKEN_PROGRAM).toBuffer(),
      new PublicKey(mintKey).toBuffer(),
    ],
    new PublicKey(ATA_PROGRAM),
  );
  if (expected.toBase58() !== ataKey)
    throw new Error("derived ATA address mismatch");

  const existing = ledger.get(ataKey);
  if (existing && (existing.lamports > 0 || existing.data.length > 0)) {
    if (disc === 1) return;
    throw new Error("associated token account already exists");
  }

  const rent = rentExemption(165);
  const payer = ledger.ensure(payerKey);
  if (payer.lamports < rent) throw new Error("insufficient lamports for rent");
  payer.lamports -= rent;

  const acc: Account = {
    lamports: rent,
    owner: TOKEN_PROGRAM,
    data: Buffer.alloc(165),
    executable: false,
  };
  writeTokenInit(acc, mintKey, ownerKey);
  ledger.set(ataKey, acc);
}

// ═══════════════════════════════════════════════════════════════════════════
//  Transaction processor
// ═══════════════════════════════════════════════════════════════════════════

function readCompactU16(
  buf: Buffer,
  off: number,
): [value: number, bytesRead: number] {
  let val = 0,
    len = 0;
  for (let i = 0; i < 3; i++) {
    const b = buf[off + i];
    val |= (b & 0x7f) << (i * 7);
    len++;
    if ((b & 0x80) === 0) break;
  }
  return [val, len];
}

function processTransaction(raw: Buffer): string {
  const tx = Transaction.from(raw);

  const [numSigs, lenBytes] = readCompactU16(raw, 0);
  const msgBytes = raw.subarray(lenBytes + numSigs * 64);

  if (!tx.recentBlockhash || !ledger.blockhashes.has(tx.recentBlockhash))
    throw new Error("blockhash not found");

  const signers = new Set<string>();
  for (const { publicKey, signature } of tx.signatures) {
    if (!signature || signature.every((b: number) => b === 0))
      throw new Error("missing signature");
    if (!nacl.sign.detached.verify(msgBytes, signature, publicKey.toBytes()))
      throw new Error("invalid signature");
    signers.add(publicKey.toBase58());
  }

  const touched = new Set<string>();
  if (tx.feePayer) touched.add(tx.feePayer.toBase58());
  for (const ix of tx.instructions)
    for (const k of ix.keys) touched.add(k.pubkey.toBase58());

  const snap = ledger.snapshot(touched);
  try {
    for (const ix of tx.instructions) executeInstruction(ix, signers);
  } catch (err) {
    ledger.restore(snap);
    throw err;
  }

  const sig = bs58.encode(tx.signatures[0].signature!);
  ledger.recordSig(sig);
  ledger.bumpSlot();
  return sig;
}

// ═══════════════════════════════════════════════════════════════════════════
//  Express JSON-RPC 2.0 server
// ═══════════════════════════════════════════════════════════════════════════

const app = express();
app.use(express.json({ limit: "1mb" }));

class RpcError extends Error {
  constructor(
    public code: number,
    message: string,
  ) {
    super(message);
  }
}

app.post("/", (req: Request, res: Response) => {
  const { jsonrpc, id, method, params } = req.body;

  if (jsonrpc !== "2.0" || id === undefined || !method) {
    return res.json({
      jsonrpc: "2.0",
      id: id ?? null,
      error: { code: -32600, message: "Invalid request" },
    });
  }

  try {
    return res.json({
      jsonrpc: "2.0",
      id,
      result: dispatch(method, params ?? []),
    });
  } catch (err: any) {
    return res.json({
      jsonrpc: "2.0",
      id,
      error: {
        code: err instanceof RpcError ? err.code : -32003,
        message: err.message ?? "Transaction failed",
      },
    });
  }
});

function dispatch(method: string, params: any[]): any {
  switch (method) {
    case "getVersion":
      return { "solana-core": "1.18.26", "feature-set": 1 };
    case "getSlot":
      return ledger.slot;
    case "getBlockHeight":
      return ledger.blockHeight;
    case "getHealth":
      return "ok";
    case "getLatestBlockhash":
      return blockhashResponse(ledger.newBlockhash());
    case "getRecentBlockhash":
      return recentBlockhashResponse(ledger.newBlockhash());
    case "isBlockhashValid":
      return ctxValue(
        typeof params[0] === "string" && ledger.blockhashes.has(params[0]),
      );
    case "getEpochInfo":
      return {
        absoluteSlot: ledger.slot,
        blockHeight: ledger.blockHeight,
        epoch: 0,
        slotIndex: ledger.slot,
        slotsInEpoch: 432000,
        transactionCount: 0,
      };
    case "getFeeForMessage":
      return ctxValue(5000);
    case "getBalance":
      return handleGetBalance(params);
    case "getAccountInfo":
      return handleGetAccountInfo(params);
    case "getMultipleAccounts":
      return handleGetMultipleAccounts(params);
    case "getMinimumBalanceForRentExemption":
      return rentExemption(typeof params[0] === "number" ? params[0] : 0);
    case "getTokenAccountBalance":
      return handleGetTokenAccountBalance(params);
    case "getTokenSupply":
      return handleGetTokenSupply(params);
    case "getTokenAccountsByOwner":
      return handleGetTokenAccountsByOwner(params);
    case "requestAirdrop":
      return handleRequestAirdrop(params);
    case "sendTransaction":
      return handleSendTransaction(params);
    case "getSignatureStatuses":
      return handleGetSignatureStatuses(params);
    case "simulateTransaction":
      return ctxValue({
        err: null,
        logs: [],
        accounts: null,
        unitsConsumed: 0,
        returnData: null,
      });
    case "confirmTransaction":
      return ctxValue({ err: null });
    default:
      throw new RpcError(-32601, `Method not found: ${method}`);
  }
}

// ── Helpers ──────────────────────────────────────────────────────────────

function ctxValue(value: any) {
  return { context: { slot: ledger.slot }, value };
}

function blockhashResponse(bh: string) {
  return ctxValue({
    blockhash: bh,
    lastValidBlockHeight: ledger.blockHeight + 150,
  });
}

function recentBlockhashResponse(bh: string) {
  return ctxValue({
    blockhash: bh,
    feeCalculator: { lamportsPerSignature: 5000 },
  });
}

function formatAccount(acc: Account) {
  return {
    data: [acc.data.toString("base64"), "base64"],
    executable: acc.executable,
    lamports: acc.lamports,
    owner: acc.owner,
    rentEpoch: 0,
    space: acc.data.length,
  };
}

// ── Handlers ────────────────────────────────────────────────────────────

function handleGetBalance(params: any[]) {
  if (!params[0]) throw new RpcError(-32602, "missing pubkey");
  const acc = ledger.get(params[0]);
  return ctxValue(acc ? acc.lamports : 0);
}

function handleGetAccountInfo(params: any[]) {
  if (!params[0]) throw new RpcError(-32602, "missing pubkey");
  const acc = ledger.get(params[0]);
  return ctxValue(acc ? formatAccount(acc) : null);
}

function handleGetMultipleAccounts(params: any[]) {
  const keys: string[] = params[0] ?? [];
  return ctxValue(
    keys.map((k) => {
      const a = ledger.get(k);
      return a ? formatAccount(a) : null;
    }),
  );
}

function handleGetTokenAccountBalance(params: any[]) {
  if (!params[0]) throw new RpcError(-32602, "missing pubkey");
  const acc = ledger.get(params[0]);
  if (!acc || acc.owner !== TOKEN_PROGRAM || acc.data.length < 165)
    throw new RpcError(-32602, "not a token account");
  const tok = readTokenAccount(acc.data);
  const mintAcc = ledger.get(tok.mint);
  const decimals =
    mintAcc && mintAcc.data.length >= 82 ? readMint(mintAcc.data).decimals : 0;
  const uiAmount = tok.amount / Math.pow(10, decimals);
  return ctxValue({
    amount: tok.amount.toString(),
    decimals,
    uiAmount,
    uiAmountString: uiAmount.toString(),
  });
}

function handleGetTokenSupply(params: any[]) {
  if (!params[0]) throw new RpcError(-32602, "missing mint pubkey");
  const acc = ledger.get(params[0]);
  if (!acc || acc.owner !== TOKEN_PROGRAM || acc.data.length < 82)
    throw new RpcError(-32602, "not a mint account");
  const mint = readMint(acc.data);
  const uiAmount = mint.supply / Math.pow(10, mint.decimals);
  return ctxValue({
    amount: mint.supply.toString(),
    decimals: mint.decimals,
    uiAmount,
    uiAmountString: uiAmount.toString(),
  });
}

function handleGetTokenAccountsByOwner(params: any[]) {
  const ownerKey = params[0];
  const filter = params[1] || {};
  if (!ownerKey) throw new RpcError(-32602, "missing owner");

  const results: any[] = [];
  for (const [pubkey, acc] of ledger.accounts) {
    if (acc.owner !== TOKEN_PROGRAM || acc.data.length < 165) continue;
    const tok = readTokenAccount(acc.data);
    if (tok.state === 0 || tok.owner !== ownerKey) continue;
    if (filter.mint && tok.mint !== filter.mint) continue;
    if (filter.programId && acc.owner !== filter.programId) continue;
    results.push({ pubkey, account: formatAccount(acc) });
  }
  return ctxValue(results);
}

function handleRequestAirdrop(params: any[]) {
  if (!params[0] || params[1] === undefined)
    throw new RpcError(-32602, "missing pubkey or lamports");
  ledger.ensure(params[0]).lamports += params[1] as number;
  const sig = ledger.newSignature();
  ledger.recordSig(sig);
  ledger.bumpSlot();
  return sig;
}

function handleSendTransaction(params: any[]) {
  if (!params[0]) throw new RpcError(-32602, "missing transaction data");
  const encoding = (params[1] || {}).encoding || "base64";
  let raw: Buffer;
  try {
    raw =
      encoding === "base64"
        ? Buffer.from(params[0], "base64")
        : Buffer.from(bs58.decode(params[0]));
  } catch {
    throw new RpcError(-32602, "bad encoding");
  }
  try {
    return processTransaction(raw);
  } catch (err: any) {
    throw new RpcError(-32003, err.message ?? "transaction simulation failed");
  }
}

function handleGetSignatureStatuses(params: any[]) {
  const sigs: string[] = params[0] ?? [];
  return ctxValue(
    sigs.map((s) => {
      const rec = ledger.signatures.get(s);
      return rec
        ? {
            slot: rec.slot,
            confirmations: null,
            err: null,
            confirmationStatus: "confirmed",
          }
        : null;
    }),
  );
}

// ═══════════════════════════════════════════════════════════════════════════

const PORT = 3000;
app.listen(PORT, () =>
  console.log(`Mini Solana Validator running on port ${PORT}`),
);
