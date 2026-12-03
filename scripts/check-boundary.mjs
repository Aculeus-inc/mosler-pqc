#!/usr/bin/env node
import { readFile, readdir, realpath, lstat } from "node:fs/promises"
import { isBuiltin } from "node:module"
import path from "node:path"
import { fileURLToPath, pathToFileURL } from "node:url"
import vm from "node:vm"
import { Worker, isMainThread } from "node:worker_threads"

const root = fileURLToPath(new URL("../", import.meta.url))
const deniedText = [
  ["orgs", "aculeus", "ai"].join("."),
  [3, 214, 86, 209].join("."),
  ["livewired", "v4"].join("-"),
  ["dayton", "aculeus", "internal"].join("-"),
  ["aculeus", "orgs"].join("-"),
]
const privateKeyMarker = ["BEGIN", "PRIVATE", "KEY"].join(" ")
const credentialPrefix = ["sk-(?:ant|proj)-", "gh[po]_", "A" + "KIA"].join("|")
const credential = new RegExp(`(?:${credentialPrefix})[A-Za-z0-9_-]+`, "u")
const internalPath = /(?:^|\/)(?:(?:dayton|gateway\/privacy|kernel|epistemic|cyber)(?:\/|$)|@?simplewebauthn(?:[./-]|$))/iu
const errors = []

function insideRoot(target) {
  const relative = path.relative(root, target)
  return !relative.startsWith(".." + path.sep) && relative !== ".." && !path.isAbsolute(relative)
}

async function checkSpecifier(file, specifier) {
  if (specifier.startsWith("node:") && isBuiltin(specifier)) return
  if (!/^\.\.?\//u.test(specifier) || /[\\%?#]/u.test(specifier) || internalPath.test(specifier)) {
    throw new Error("external, encoded, or internal import")
  }
  const resolved = fileURLToPath(new URL(specifier, pathToFileURL(file)))
  if (!insideRoot(resolved) || !insideRoot(await realpath(resolved))) throw new Error("import escapes repository")
  if (internalPath.test(path.relative(root, resolved).split(path.sep).join("/"))) throw new Error("internal import")
}

async function inspect(file) {
  const source = await readFile(file, "utf8")
  for (const text of deniedText) {
    if (source.toLowerCase().includes(text)) throw new Error("internal identifier found")
  }
  if (credential.test(source)) throw new Error("credential prefix with token material found")
  if (source.includes(privateKeyMarker)) {
    const testFile = path.relative(root, file).startsWith("test" + path.sep)
    const generated = /\b(?:generate\w*KeyPair(?:Sync)?|subtle\.generateKey)\s*\(/u.test(source)
    const pemBody = new RegExp(privateKeyMarker + String.raw`-----(?:\s|\\[rn])*[A-Za-z0-9+/=]{16,}`, "u")
    if (!testFile || !generated || pemBody.test(source)) throw new Error("private key material found")
  }
  if (!/\.[cm]?js$/iu.test(file)) return

  // Use Node's ESM parser for import and re-export declarations. No audited code is executed.
  const mod = new vm.SourceTextModule(source, { identifier: file })
  for (const specifier of mod.dependencySpecifiers) await checkSpecifier(file, specifier)

  // Runtime loads must have a single, directly inspectable literal specifier.
  const trivia = String.raw`(?:\s|\/\*[\s\S]*?\*\/|\/\/[^\n]*(?:\n|$))*`
  const call = new RegExp(String.raw`\b(?:import|require)${trivia}\(${trivia}`, "gu")
  for (const match of source.matchAll(call)) {
    const literal = /^(["'`])([^"'\x60\\\r\n]+)\1\s*\)/u.exec(source.slice(match.index + match[0].length))
    if (!literal || literal[2].includes("${")) throw new Error("computed module specifier")
    await checkSpecifier(file, literal[2])
  }
}

async function walk(file) {
  try {
    const stat = await lstat(file)
    if (stat.isSymbolicLink()) throw new Error("symlink in audited source")
    if (stat.isDirectory()) {
      for (const name of await readdir(file)) await walk(path.join(file, name))
    } else if (stat.isFile()) {
      await inspect(file)
    } else throw new Error("unexpected filesystem entry")
  } catch (error) {
    errors.push(`${path.relative(root, file)}: ${error.message}`)
  }
}

if (isMainThread) {
  // SourceTextModule is behind this flag on Node 24. Enable it only for the parser.
  const parser = new Worker(new URL(import.meta.url), { execArgv: ["--experimental-vm-modules", "--disable-warning=ExperimentalWarning"] })
  parser.on("exit", code => { process.exitCode = code })
} else {
  for (const entry of ["src", "bin", "test", "scripts", "package.json"]) await walk(path.join(root, entry))
  const pkg = JSON.parse(await readFile(path.join(root, "package.json"), "utf8"))
  for (const field of ["dependencies", "devDependencies"]) {
    const value = pkg[field]
    if (!value || typeof value !== "object" || Array.isArray(value) || Object.keys(value).length) {
      errors.push(`package.json: ${field} must be an empty object`)
    }
  }
  if (errors.length) {
    console.error(errors.join("\n"))
    process.exitCode = 1
  } else console.log("Boundary check passed.")
}
