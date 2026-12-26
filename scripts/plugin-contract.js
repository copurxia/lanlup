#!/usr/bin/env node
// 插件运行时契约检查：在桩宿主中实例化 wasm，校验 lanlu_plugin_info 元数据、
// 分配器契约与非法输入错误路径。不执行真实网络/宿主业务逻辑。
//
// 用法:
//   node scripts/plugin-contract.js --plugins-toml plugins.toml --dist dist [--plugin NAME]... [--all]
//   node scripts/plugin-contract.js --plugins-toml plugins.toml --plugin NAME --wasm path/to/plugin.wasm
const fs = require('fs');
const path = require('path');

const REQUIRED_EXPORTS = [
  'lanlu_plugin_alloc',
  'lanlu_plugin_free',
  'lanlu_plugin_info',
  'lanlu_plugin_info_len',
  'lanlu_plugin_run',
  'lanlu_plugin_result_len',
  'lanlu_plugin_last_error',
  'lanlu_plugin_last_error_len',
];
const ALLOWED_IMPORT_MODULES = ['wasmedge_host', 'wasi_snapshot_preview1'];

function usage(message) {
  if (message) console.error(message);
  console.error('usage: plugin-contract.js --plugins-toml FILE --dist DIR [--plugin NAME]... [--all]');
  console.error('   or: plugin-contract.js --plugins-toml FILE --plugin NAME --wasm FILE');
  process.exit(2);
}

function parseArgs(argv) {
  const opts = { plugins: [], all: false, pluginsToml: '', dist: 'dist', wasm: '' };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    const need = () => {
      if (i + 1 >= argv.length) usage('missing value for ' + arg);
      return argv[++i];
    };
    if (arg === '--plugins-toml') opts.pluginsToml = need();
    else if (arg === '--dist') opts.dist = need();
    else if (arg === '--plugin') opts.plugins.push(need());
    else if (arg === '--wasm') opts.wasm = need();
    else if (arg === '--all') opts.all = true;
    else if (arg === '-h' || arg === '--help') usage();
    else usage('unknown argument: ' + arg);
  }
  if (!opts.pluginsToml) usage('--plugins-toml is required');
  if (!opts.all && opts.plugins.length === 0) usage('select plugins with --plugin NAME or --all');
  if (opts.wasm && opts.plugins.length !== 1) usage('--wasm requires exactly one --plugin');
  return opts;
}

function parsePluginsToml(file) {
  const text = fs.readFileSync(file, 'utf8');
  const plugins = [];
  let current = null;
  for (const rawLine of text.split('\n')) {
    const line = rawLine.trim();
    if (line === '[[plugin]]') {
      current = {};
      plugins.push(current);
      continue;
    }
    if (!current) continue;
    const match = line.match(/^([A-Za-z0-9_]+)\s*=\s*"([^"]*)"$/);
    if (match) current[match[1]] = match[2];
  }
  return plugins.filter((plugin) => typeof plugin.name === 'string' && plugin.name.length > 0);
}

function readBytes(ex, ptr, len) {
  const memory = new Uint8Array(ex.memory.buffer);
  if (ptr < 0 || len < 0 || ptr + len > memory.length) {
    throw new Error('guest memory range out of bounds: ptr=' + ptr + ' len=' + len);
  }
  return Buffer.from(memory.subarray(ptr, ptr + len));
}

function readGuestString(ex, ptrFn, lenFn) {
  const ptr = ex[ptrFn]() >>> 0;
  const len = ex[lenFn]() >>> 0;
  if (len === 0) return '';
  return readBytes(ex, ptr, len).toString('utf8');
}

function makeImports(mod) {
  const noop = () => 0;
  const imports = {};
  for (const imp of WebAssembly.Module.imports(mod)) {
    if (!imports[imp.module]) {
      imports[imp.module] = new Proxy({}, { get: () => noop });
    }
  }
  return imports;
}

function checkInfoFields(info, plugin) {
  const errors = [];
  if (info === null || typeof info !== 'object' || Array.isArray(info)) {
    return ['plugin info must be a JSON object'];
  }
  const hasText = (value) => typeof value === 'string' && value.trim().length > 0;
  if (!hasText(info.name)) errors.push('info.name must be a non-empty string');
  if (!hasText(info.version)) errors.push('info.version must be a non-empty string');

  for (const key of ['type', 'plugin_type']) {
    if (Object.prototype.hasOwnProperty.call(info, key) && typeof info[key] !== 'string') {
      errors.push('info.' + key + ' must be a string when present');
    }
  }
  const runtimeType = String(info.type || info.plugin_type || '').trim();
  if (!runtimeType) errors.push('one of info.type / info.plugin_type must be non-empty');
  if (runtimeType && plugin.kind && runtimeType.toLowerCase() !== plugin.kind.toLowerCase()) {
    errors.push('info type "' + runtimeType + '" does not match plugins.toml kind "' + plugin.kind + '"');
  }
  if (Object.prototype.hasOwnProperty.call(info, 'namespace') && typeof info.namespace !== 'string') {
    errors.push('info.namespace must be a string when present');
  }
  for (const key of ['permissions', 'pre', 'after', 'parameters']) {
    if (Object.prototype.hasOwnProperty.call(info, key) && !Array.isArray(info[key])) {
      errors.push('info.' + key + ' must be an array when present');
    }
  }
  if (Object.prototype.hasOwnProperty.call(info, 'abi_version')) {
    if (info.abi_version !== 1) errors.push('info.abi_version must be 1 when present');
  }
  return errors;
}

function checkOne(plugin, wasmPath, invalidInput) {
  const errors = [];
  let bytes;
  try {
    bytes = fs.readFileSync(wasmPath);
  } catch (err) {
    return ['cannot read ' + wasmPath + ': ' + err.message];
  }

  let mod;
  try {
    mod = new WebAssembly.Module(bytes);
  } catch (err) {
    return ['invalid wasm: ' + err.message];
  }

  const exportMap = new Map(WebAssembly.Module.exports(mod).map((e) => [e.name, e.kind]));
  for (const name of REQUIRED_EXPORTS) {
    if (exportMap.get(name) !== 'function') errors.push('missing function export: ' + name);
  }
  if (exportMap.get('memory') !== 'memory') errors.push('missing exported memory');

  for (const imp of WebAssembly.Module.imports(mod)) {
    if (!ALLOWED_IMPORT_MODULES.includes(imp.module)) {
      errors.push('disallowed import module: ' + imp.module + '::' + imp.name);
    }
  }
  if (errors.length > 0) return errors;

  let ex;
  try {
    ex = new WebAssembly.Instance(mod, makeImports(mod)).exports;
  } catch (err) {
    return ['instantiate failed: ' + err.message];
  }

  try {
    // 1) plugin info 契约：有效 JSON、字段齐全、kind 与 plugins.toml 一致、重复调用稳定。
    const infoRawFirst = readGuestString(ex, 'lanlu_plugin_info', 'lanlu_plugin_info_len');
    const infoRawSecond = readGuestString(ex, 'lanlu_plugin_info', 'lanlu_plugin_info_len');
    if (!infoRawFirst) {
      errors.push('lanlu_plugin_info returned empty payload');
    } else {
      if (infoRawFirst !== infoRawSecond) errors.push('lanlu_plugin_info is not deterministic');
      let info;
      try {
        info = JSON.parse(infoRawFirst);
      } catch (err) {
        errors.push('plugin info is not valid JSON: ' + err.message);
      }
      if (info !== undefined) errors.push(...checkInfoFields(info, plugin));
    }

    // 2) 分配器契约：alloc(0) == 0；alloc(n) 返回可写内存；free 可正常释放。
    if ((ex.lanlu_plugin_alloc(0) >>> 0) !== 0) errors.push('alloc(0) must return 0');
    const probe = ex.lanlu_plugin_alloc(8) >>> 0;
    if (!probe) {
      errors.push('alloc(8) returned null pointer');
    } else {
      const memory = new Uint8Array(ex.memory.buffer);
      if (probe + 8 > memory.length) errors.push('alloc(8) returned out-of-bounds pointer');
      ex.lanlu_plugin_free(probe, 8);
    }

    // 3) 非法输入错误路径：不得 trap，返回值 0，result 为空，last_error 非空且可读。
    const inputPtr = ex.lanlu_plugin_alloc(invalidInput.length) >>> 0;
    if (!inputPtr) {
      errors.push('alloc(fixture_len) returned null pointer');
    } else {
      new Uint8Array(ex.memory.buffer, inputPtr, invalidInput.length).set(invalidInput);
      const rc = ex.lanlu_plugin_run(inputPtr, invalidInput.length) >>> 0;
      const resultLen = ex.lanlu_plugin_result_len() >>> 0;
      const errorText = readGuestString(ex, 'lanlu_plugin_last_error', 'lanlu_plugin_last_error_len');
      if (rc !== 0) errors.push('malformed input: run returned ' + rc + ', expected 0');
      if (resultLen !== 0) errors.push('malformed input: result_len must be 0, got ' + resultLen);
      if (!errorText.trim()) errors.push('malformed input: last_error is empty');
      ex.lanlu_plugin_free(inputPtr, invalidInput.length);
    }

    // 4) 空对象冒烟：无宿主业务调用，只要求不 trap，并且成功结果可解析 / 失败错误非空。
    const smoke = Buffer.from('{}', 'utf8');
    const smokePtr = ex.lanlu_plugin_alloc(smoke.length) >>> 0;
    if (!smokePtr) {
      errors.push('alloc(smoke_len) returned null pointer');
    } else {
      new Uint8Array(ex.memory.buffer, smokePtr, smoke.length).set(smoke);
      try {
        const rc = ex.lanlu_plugin_run(smokePtr, smoke.length) >>> 0;
        const resultLen = ex.lanlu_plugin_result_len() >>> 0;
        const errorText = readGuestString(ex, 'lanlu_plugin_last_error', 'lanlu_plugin_last_error_len');
        if (resultLen > 0) {
          const resultPtr = rc;
          const resultText = readBytes(ex, resultPtr, resultLen).toString('utf8');
          try {
            JSON.parse(resultText);
          } catch (err) {
            errors.push('empty-object run returned non-JSON result: ' + err.message);
          }
        } else if (!errorText.trim()) {
          errors.push('empty-object run returned neither result nor error');
        }
      } catch (err) {
        // WebAssembly traps surface as JS errors; record and continue.
        errors.push('empty-object run trapped: ' + err.message);
      }
      ex.lanlu_plugin_free(smokePtr, smoke.length);
    }
  } catch (err) {
    errors.push('contract check threw: ' + err.message);
  }
  return errors;
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const allPlugins = parsePluginsToml(opts.pluginsToml);
  const selected = opts.all
    ? allPlugins
    : opts.plugins.map((name) => {
        const plugin = allPlugins.find((p) => p.name === name);
        if (!plugin) usage('plugin not found in plugins.toml: ' + name);
        return plugin;
      });
  if (selected.length === 0) usage('no plugins found in ' + opts.pluginsToml);

  const fixturePath = path.join(__dirname, '..', 'contracts', 'fixtures', 'invalid-plugin-input.txt');
  const invalidInput = fs.readFileSync(fixturePath);

  let failed = 0;
  for (const plugin of selected) {
    let wasmPath = opts.wasm;
    if (!wasmPath) {
      const candidates = [
        path.join(opts.dist, plugin.name, plugin.name + '.wasm'),
        path.join(opts.dist, plugin.name, plugin.name.replace(/-/g, '_') + '.wasm'),
      ];
      wasmPath = candidates.find((candidate) => fs.existsSync(candidate)) || candidates[0];
    }
    const errors = checkOne(plugin, wasmPath, invalidInput);
    if (errors.length === 0) {
      console.log('✅ ' + plugin.name.padEnd(22) + ' contract OK (info, alloc, error-path, smoke)');
    } else {
      failed += 1;
      console.error('❌ ' + plugin.name.padEnd(22) + ' contract failures:');
      for (const error of errors) console.error('   - ' + error);
    }
  }
  console.log('\n' + selected.length + ' plugin(s) checked, ' + failed + ' failed');
  process.exit(failed === 0 ? 0 : 2);
}

main();
