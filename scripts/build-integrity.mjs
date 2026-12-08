import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync, mkdirSync, mkdtempSync, rmSync, readdirSync, lstatSync, realpathSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join, resolve, relative, sep } from 'node:path';
import { pathToFileURL } from 'node:url';

const registry = 'https://registry.npmjs.org/';
const digest = (data, algorithm='sha256', encoding='hex') => createHash(algorithm).update(data).digest(encoding);
const fail = message => { throw new Error(message); };
export function approvedRegistry(value) {
  if (typeof value !== 'string') return false;
  try {
    const u = new URL(value);
    return u.origin === 'https://registry.npmjs.org' && !u.username && !u.password &&
      u.pathname === '/' && !u.search && !u.hash;
  } catch { return false; }
}
export function validateEnvironment(env) {
  for (const [key, value] of Object.entries(env)) {
    if (!value) continue;
    const name = key.toUpperCase();
    if (name === 'NPM_CONFIG_REGISTRY' && !approvedRegistry(value)) fail('Unapproved npm registry');
    if (['ESBUILD_BINARY_PATH','NODE_OPTIONS','NODE_PATH','NODE_EXTRA_CA_CERTS','NODE_TLS_REJECT_UNAUTHORIZED','NPM_CONFIG_CAFILE','NPM_CONFIG_CA','NPM_CONFIG_PROXY','NPM_CONFIG_HTTPS_PROXY','NPM_CONFIG_REPLACE_REGISTRY_HOST','NPM_CONFIG_SCRIPT_SHELL'].includes(name)) fail('Disallowed build environment override: '+name);
    if (name === 'NPM_CONFIG_STRICT_SSL' && value !== 'true') fail('TLS verification is required');
  }
}
export function validateLock(lock) {
  if (lock?.lockfileVersion !== 3 || !lock.packages || !Object.hasOwn(lock.packages,'')) fail('A committed npm lockfile v3 is required');
  let packages=0;
  for (const [name, item] of Object.entries(lock.packages)) {
    if (!name) continue;
    if (!item || typeof item.resolved !== 'string' || item.link || !/^sha512-[A-Za-z0-9+/]{86}==$/.test(item.integrity || '')) fail('Unpinned or unsupported package: '+name);
    let u;
    try { u = new URL(item.resolved); } catch { fail('Invalid package URL: '+name); }
    if (u.origin !== 'https://registry.npmjs.org' || u.username || u.password || u.search || u.hash || !u.pathname.endsWith('.tgz')) fail('Unapproved package URL: '+name);
    packages++;
  }
  if (!packages) fail('Empty dependency lockfile');
  return packages;
}
export function verifyBytes(actual, expected) {
  if (!Buffer.isBuffer(actual) || !Buffer.isBuffer(expected) || !actual.equals(expected)) fail('Native binary integrity mismatch');
  return digest(actual);
}
function npm(args, options={}) { return execFileSync('npm',args,{encoding:'utf8',stdio:['ignore','pipe','pipe'],...options}); }
function getLock() { return JSON.parse(readFileSync('package-lock.json','utf8')); }
function preflight() {
  validateEnvironment(process.env);
  const config = JSON.parse(npm(['config','list','--json']));
  if (!approvedRegistry(config.registry) || config['strict-ssl'] !== true) fail('Effective npm registry/TLS policy is not approved');
  for (const [key,value] of Object.entries(config)) {
    if (key.endsWith(':registry') && value && !approvedRegistry(value)) fail('Unapproved scoped registry');
    if (['ca','cafile','proxy','https-proxy','script-shell'].includes(key) && value) fail('Unapproved npm config override: '+key);
  }
  console.log('Build preflight: '+validateLock(getLock())+' pinned registry packages');
}
function nativeEvidence() {
  const lock=getLock();
  validateLock(lock);
  const parent=lock.packages['node_modules/esbuild'];
  if (!parent) return {status:'not-present'};
  if (process.platform!=='linux' || process.arch!=='x64') fail('Native verification supports Linux x64 only');
  const key='node_modules/@esbuild/linux-x64';
  const entry=lock.packages[key];
  if (!entry || entry.version!==parent.version) fail('Missing matching native esbuild package');
  const dir=mkdtempSync(join(tmpdir(),'qrv-binary-'));
  try {
    const packed=JSON.parse(npm(['pack','--offline','--ignore-scripts','--json','--pack-destination',dir,entry.resolved]));
    const filename=packed[0]?.filename;
    if (typeof filename!=='string' || !/^[\w.-]+\.tgz$/.test(filename)) fail('Invalid cached package filename');
    const archive=join(dir,filename);
    if ('sha512-'+digest(readFileSync(archive),'sha512','base64')!==entry.integrity) fail('Native package archive integrity mismatch');
    const expected=execFileSync('tar',['-xOf',archive,'package/bin/esbuild'],{maxBuffer:64*1024*1024});
    const binary=join(key,'bin/esbuild');
    if (!lstatSync(binary).isFile()) fail('Native binary is not a regular file');
    const hash=verifyBytes(readFileSync(binary),expected);
    // Force esbuild to use the verified optional package, not a downloaded fallback.
    return {status:'matched-lockfile-archive',package:'@esbuild/linux-x64',version:entry.version,sha256:hash};
  } finally { rmSync(dir,{recursive:true,force:true}); }
}
function artifactHashes(root) {
  const base=resolve(root), result=[];
  if (!lstatSync(base).isDirectory() || realpathSync(base)!==base) fail('Invalid artifact root');
  function walk(dir) {
    for (const name of readdirSync(dir).sort()) {
      const path=join(dir,name), stat=lstatSync(path);
      if (stat.isDirectory()) walk(path);
      else if (stat.isFile()) result.push({path:relative(base,path).split(sep).join('/'),bytes:stat.size,sha256:digest(readFileSync(path))});
      else fail('Nonregular build artifact');
    }
  }
  walk(base);
  if (!result.length) fail('Empty build output');
  return result;
}
function evidence(mode) {
  const count=validateLock(getLock());
  const native=JSON.parse(readFileSync('qrv-build-evidence/native.json','utf8'));
  const commit=execFileSync('git',['rev-parse','HEAD'],{encoding:'utf8'}).trim();
  const artifacts=mode==='platform'?artifactHashes('dist'):[];
  writeFileSync('qrv-build-evidence/receipt.json',JSON.stringify({
    schema:'qrv-build-evidence/0.1',status:'unsigned-ci-evidence',commit,repository:process.env.GITHUB_REPOSITORY||null,
    node:process.version,mode,lockSha256:digest(readFileSync('package-lock.json')),packages:count,native,
    sbomSha256:digest(readFileSync('qrv-build-evidence/sbom.json')),artifacts,
    artifactScope:mode==='platform'?'dist-files':'source-only-no-build-artifact'
  },null,2)+'\n');
}
if (process.argv[1] && import.meta.url===pathToFileURL(resolve(process.argv[1])).href) {
  try {
    switch(process.argv[2]) {
      case 'preflight': preflight(); break;
      case 'native': mkdirSync('qrv-build-evidence',{recursive:true}); writeFileSync('qrv-build-evidence/native.json',JSON.stringify(nativeEvidence(),null,2)+'\n'); break;
      case 'receipt': if (!['platform','api'].includes(process.argv[3])) fail('Invalid evidence mode'); evidence(process.argv[3]); break;
      default: fail('Usage: build-integrity.mjs preflight|native|receipt platform|api');
    }
  } catch (error) {
    // Do not print raw subprocess errors, configuration values, or credentials.
    console.error('QR-V build integrity failed: '+(error.status!==undefined?'subprocess failed':error.message));
    process.exitCode=1;
  }
}
