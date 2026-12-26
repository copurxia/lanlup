# 插件 ABI 与质量契约

本目录是 lanlup 插件契约（ABI、元数据、错误路径）与质量分级规则的说明，
同时存放运行时契约检查使用的通用 fixture。

## 运行时契约（`scripts/plugin-contract.js` 强制执行）

每个 `dist/<plugin>/<plugin>.wasm` 必须满足：

1. **导出**：`lanlu_plugin_alloc`、`lanlu_plugin_free`、`lanlu_plugin_info`、
   `lanlu_plugin_info_len`、`lanlu_plugin_run`、`lanlu_plugin_result_len`、
   `lanlu_plugin_last_error`、`lanlu_plugin_last_error_len` 以及导出的 `memory`。
2. **导入白名单**：只允许 `wasmedge_host` 与 `wasi_snapshot_preview1`。
3. **元数据**：`lanlu_plugin_info()` 返回合法 JSON 对象；`name`/`version` 非空；
   `type`（或 `plugin_type`）与 `plugins.toml` 的 `kind` 一致（大小写不敏感）；
   `namespace`/字符串字段与 `permissions`/`pre`/`after`/`parameters` 数组类型正确；
   `abi_version` 若存在必须为 `1`；重复调用结果稳定。
4. **分配器**：`lanlu_plugin_alloc(0) == 0`；`lanlu_plugin_alloc(n)` 返回可写且不越界；
   `lanlu_plugin_free(ptr, n)` 不 trap；`free(0, n)` / `free(ptr, 0)` 为安全空操作。
5. **错误路径**：传入非法输入 fixture（`fixtures/invalid-plugin-input.txt`）时不得 trap，
   `lanlu_plugin_run` 返回 `0`、`result_len == 0`、`last_error` 非空。
6. **空对象冒烟**：传入 `{}` 时不得 trap；有结果时必须是合法 JSON，无结果时 `last_error` 非空。
   该检查不发起真实网络请求（宿主导入全部为返回 0 的桩函数）。

## 质量分层

`xtask report --all` 依据静态证据输出每插件等级（运行期门禁由 CI 另行强制）：

| 等级 | 条件 |
|------|------|
| bronze | 已登记 `plugins.toml`，产物存在且通过 `check-wasm`（导出/导入/内存/体积） |
| silver | bronze + crate 内至少 1 个 `#[test]` 单元测试 |
| gold | silver + crate 含 `fixtures/` 或 `testdata/` 回归 fixture 目录 |

CI 额外保证：单元测试实际通过（`cargo test --locked`）、运行时契约检查通过
（`plugin-contract.js`）、产物在打包/发布前完成上述全部校验。

## 本地命令

```bash
# 1. 清单与仓库布局校验
cargo run --manifest-path xtask/Cargo.toml -- list --check

# 2. 宿主机单元测试（按插件 / 全部 / 变更集）
cargo run --manifest-path xtask/Cargo.toml -- test --all
cargo run --manifest-path xtask/Cargo.toml -- test --changed --base origin/master

# 3. 静态 wasm 校验（默认校验全部 dist 产物）
cargo run --manifest-path xtask/Cargo.toml -- build --all
cargo run --manifest-path xtask/Cargo.toml -- check-wasm --all

# 4. 运行时契约检查
cargo run --manifest-path xtask/Cargo.toml -- contract --all

# 5. 质量证据表
cargo run --manifest-path xtask/Cargo.toml -- report --all
```

## 新增插件检查清单

- 在 `plugins.toml` 登记 `name` / `dir` / `package` / `kind`。
- 实现全部导出与 `memory`，导入仅使用白名单模块。
- `plugin_info` 的 `type`/`plugin_type` 与 `kind` 保持一致。
- 为解析器/映射逻辑补单元测试；涉及站点响应的解析至少放一份 fixture 到 `crate/fixtures/`，
  测试中用 `include_str!` 读取，便于站点改版时替换样本回归。
- 本地跑通上面 1–5 全部命令。
