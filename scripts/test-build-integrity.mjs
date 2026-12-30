import test from 'node:test';
import assert from 'node:assert/strict';
import { approvedRegistry,validateEnvironment,validateLock,verifyBytes } from './build-integrity.mjs';
const item={version:'1.0.0',resolved:'https://registry.npmjs.org/example/-/example-1.0.0.tgz',integrity:'sha512-'+Buffer.alloc(64).toString('base64')};
const lock=(entry=item)=>({lockfileVersion:3,packages:{'':{},'node_modules/example':entry}});
test('registry must be exact HTTPS origin',()=>{
  assert.equal(approvedRegistry('https://registry.npmjs.org'),true);
  for(const value of ['http://registry.npmjs.org','https://registry.npmjs.org.evil.test','https://registry.npmjs.org@evil.test','https://user@registry.npmjs.org','https://registry.npmjs.org/path','https://registry.npmjs.org/?x=1']) assert.equal(approvedRegistry(value),false);
});
test('environment overrides rejected without exposing values',()=>{
  validateEnvironment({NPM_CONFIG_REGISTRY:'https://registry.npmjs.org/',npm_config_strict_ssl:'true'});
  for(const env of [{npm_config_registry:'http://example.test'},{ESBUILD_BINARY_PATH:'/tmp/example'},{NODE_OPTIONS:'--require example'},{NODE_TLS_REJECT_UNAUTHORIZED:'0'},{npm_config_strict_ssl:'false'}]) assert.throws(()=>validateEnvironment(env));
});
test('lock rejects missing or unsafe package evidence',()=>{
  assert.equal(validateLock(lock()),1);
  for(const entry of [{...item,integrity:undefined},{...item,integrity:'sha1-abc'},{...item,resolved:'http://registry.npmjs.org/example.tgz'},{...item,resolved:'https://evil.test/example.tgz'},{...item,link:true}]) assert.throws(()=>validateLock(lock(entry)));
  assert.throws(()=>validateLock({lockfileVersion:2,packages:{}}));
});
test('native evidence detects changed bytes',()=>{
  assert.match(verifyBytes(Buffer.from('abc'),Buffer.from('abc')),/^[a-f0-9]{64}$/);
  assert.throws(()=>verifyBytes(Buffer.from('abc'),Buffer.from('abd')),/integrity mismatch/);
});
