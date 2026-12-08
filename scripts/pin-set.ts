/**
 * Store the checkout approval PIN in .env as a scrypt hash.
 *
 *   npm run pin:set                 asks for a new PIN (hidden) and writes the hash
 *   npm run pin:set -- --from-env   hashes the plain CHECKOUT_APPROVAL_PIN already in .env
 *
 * Either way the plain CHECKOUT_APPROVAL_PIN line is removed and nothing is printed
 * except the result. Restart the server afterwards.
 */

import { chmodSync, existsSync, readFileSync, renameSync, statSync, writeFileSync } from "fs";
import { resolve } from "path";

import { hashPin, MIN_PIN_LENGTH } from "../src/checkout/pin.ts";

const ENV_PATH = resolve(process.env.ENV_FILE ?? ".env");

function readHidden(prompt: string): Promise<string> {
  return new Promise((done, fail) => {
    const stdin = process.stdin;
    if (!stdin.isTTY) {
      fail(new Error("Rode este comando num terminal interativo (o PIN não é aceito por argumento nem por pipe)."));
      return;
    }
    process.stdout.write(prompt);
    let value = "";
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding("utf8");
    const onData = (chunk: string) => {
      for (const ch of chunk) {
        if (ch === "\r" || ch === "\n") {
          stdin.setRawMode(false);
          stdin.pause();
          stdin.off("data", onData);
          process.stdout.write("\n");
          done(value);
          return;
        }
        if (ch === "\u0003") {
          stdin.setRawMode(false);
          process.stdout.write("\n");
          process.exit(130);
        }
        if (ch === "\u007f" || ch === "\b") value = value.slice(0, -1);
        else if (ch >= " ") value += ch;
      }
    };
    stdin.on("data", onData);
  });
}

function parsePlainFromEnv(text: string): string | undefined {
  const line = text.split(/\r?\n/).find((l) => /^CHECKOUT_APPROVAL_PIN=/.test(l));
  if (!line) return undefined;
  let v = line.slice("CHECKOUT_APPROVAL_PIN=".length).trim();
  if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) v = v.slice(1, -1);
  return v || undefined;
}

function writeEnv(text: string, hash: string): string {
  const lines = text.split(/\r?\n/).filter((l) => !/^CHECKOUT_APPROVAL_PIN_HASH=/.test(l));
  const out: string[] = [];
  let placed = false;
  for (const l of lines) {
    if (/^CHECKOUT_APPROVAL_PIN=/.test(l)) {
      if (!placed) out.push(`CHECKOUT_APPROVAL_PIN_HASH=${hash}`);
      placed = true;
      continue; // drop the plaintext PIN
    }
    out.push(l);
  }
  if (!placed) {
    if (out.length && out[out.length - 1] === "") out.pop();
    out.push(`CHECKOUT_APPROVAL_PIN_HASH=${hash}`, "");
  }
  return out.join("\n");
}

async function main() {
  const fromEnv = process.argv.includes("--from-env");
  if (!existsSync(ENV_PATH)) throw new Error(`${ENV_PATH} não existe. Copie o .env.example primeiro.`);
  const text = readFileSync(ENV_PATH, "utf8");

  let pin: string;
  if (fromEnv) {
    const plain = parsePlainFromEnv(text);
    if (!plain) throw new Error("Não há CHECKOUT_APPROVAL_PIN preenchido no .env para converter.");
    pin = plain;
  } else {
    pin = await readHidden(`Novo PIN de aprovação (mínimo ${MIN_PIN_LENGTH} caracteres): `);
    const again = await readHidden("Repita o PIN: ");
    if (pin !== again) throw new Error("Os PINs não conferem. Nada foi alterado.");
  }
  if (pin.length < MIN_PIN_LENGTH) throw new Error(`O PIN precisa ter pelo menos ${MIN_PIN_LENGTH} caracteres. Nada foi alterado.`);

  const next = writeEnv(text, hashPin(pin));
  const mode = statSync(ENV_PATH).mode & 0o777 & ~0o077; // never wider than the current file, never group/other
  const tmp = `${ENV_PATH}.tmp-${process.pid}`;
  writeFileSync(tmp, next, { mode: mode || 0o600, flag: "wx" });
  chmodSync(tmp, mode || 0o600);
  renameSync(tmp, ENV_PATH);

  console.log(
    `${ENV_PATH}: PIN guardado como hash (CHECKOUT_APPROVAL_PIN_HASH)${fromEnv ? " e a linha com o PIN em texto puro foi removida" : ""}. Reinicie o servidor.`
  );
}

main().catch((e) => {
  console.error(`Erro: ${(e as Error).message}`);
  process.exit(1);
});
