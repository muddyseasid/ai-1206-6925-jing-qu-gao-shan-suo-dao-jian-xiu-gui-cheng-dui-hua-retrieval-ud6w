> 本地环境准备见 [RUNNING.md](RUNNING.md)。当前执行环境不提供 Docker，不要先尝试 `docker compose`。

# 景区高山索道检修规程对话检索与持证岗位权限失效 (`cableway_ops_rag`)

基于 Python 3.11 纯标准库实现的景区高山索道检修规程多轮对话检索与持证岗位权限管控系统。面向索道站检修技师与安全总监提供多轮抱索器、钢丝绳与液压制动规程检索，严格执行检索前持证岗位 ACL 裁剪、修订链消环与废止条文屏蔽、尺度不变多路融合及逐句引文溯源核验。

## 核心能力

- **多轮追问清洗与偏移还原**：`grip_dialog_lexer` 支持全半角归一化、零宽字符剥离、组合字符处理与跨轮代词指代扩展，同时精确保留每个词元在原始文本中的字符区间与 UTF-8 字节区间 `[start, end)`。
- **持证岗位前置裁剪**：`license_acl_pruner` 在召回前校验特种设备持证等级（初级 / 中级 / 高级 / 安全总监）、站点与子系统资质范围及严格半开 `[valid_from, valid_until)` UTC 有效期，同时检出同子系统重叠策略窗。
- **修订链消环与废止屏蔽**：`ropeway_rev_resolver` 通过迭代 Tarjan 强连通分量检测规程修订链中的自环与多节点环并拆解为有序有向无环图，彻底阻断已废止与已被替代的旧条文进入检索池。
- **多路尺度不变融合**：`cable_clause_fuser` 将 Okapi BM25 词项召回与高山索道工况特征向量余弦相似度通过倒数秩融合（RRF）与曝光位置纠偏合并，不受通道分值量纲缩放影响。
- **OOD 拒答与逐句溯源**：`lift_ground_check` 基于温度缩放校准概率与 Helmholtz 自由能拦截非索道分布外提问，并逐句核对核对单条目的有效引文标签与词项重合度。
- **版本乐观锁与广播失效**：`ropeway_edition_vault` 基于 SQLite WAL `BEGIN IMMEDIATE` 事务实现规程发布、条文废止与安全回切，更新 `config_hash` 并同步失效下游缓存。
- **对话规程清单与重叠系统裁决**：`authz_catalog` 在对话中返回技师当前可查规程清单并加盖本次持证状态快照（等级/标签/证书有效期/指纹/授权世代）。对临时提级授权单与常规岗位窗、新版规程与过渡期旧版规则层的同时生效，按 `RESTRICTION_UNION_SCOPED_ELEVATION_V1`  doctrine 逐条款确定性裁决：限制源取最大角色并集、提级仅在授权范围与半开窗内抬升角色、硬门禁（证书有效期/停权/站点与子系统签注）不可被提级绕过。技师状态世代单调递增，到期/停权/降级/撤签注后旧检索结果经 `release/revalidate` 重新裁决，越权条款被整单阻断或逐条过滤；发版更新岗位规则时裁决缓存经 ACL 失效广播扇出立即清空，旧放行回执因 `config_hash` 变更一律失效。
- **防篡改台账与离线评测**：`cable_cite_ledger` 维护 SHA-256 哈希链核对单台账并支持 `os.replace` 原子快照导出；`lift_rag_eval` 提供空命中安全处理下的 Recall@K、引文可溯率与越权零泄漏率评测。

## 目录结构

- `src/cableway_ops_rag/`：9 个业务子包（含 `authz_catalog` 对话规程清单与重叠裁决，另有 `overlap_adjudicator`、`authz_overlap_adjudicator`、`regulation_catalog`、`acl_catalog` 兼容别名包）与顶层编排、SQLite WAL 存储、HTTP API 与 CLI
- `configs/`：`ropeway_rag_policy.json`（含 `authz_adjudication` 裁决策略声明）与 `cableway_sops_seed.json`
- `sample_data/`：包含多轮脏文本、边界持证有效期、修订环、评测用例与 `authz_overlap_scenarios.json`（临时提级/新旧版重叠/状态失效脚本）
- `docs/`：`DESIGN.md` 与 `SPEC.md`
- `tests/`：9 个子包单元测试与端到端集成测试

## 快速运行

```bash
# 运行全部单元测试
PYTHONPATH=src python3 -m unittest discover -s tests -p "test_*.py" -v

# 运行标准检修演示场景
PYTHONPATH=src python3 -m cableway_ops_rag.cli demo

# 运行脏数据、越权边界与故障保护演示
PYTHONPATH=src python3 -m cableway_ops_rag.cli degraded

# 运行规程清单、临时提级/新旧版重叠裁决与持证状态失效脚本（15 项自检全过返回 0）
PYTHONPATH=src python3 -m cableway_ops_rag.cli catalog

# 启动纯标准库 HTTP JSON 服务（默认监听 8000，容器映射到 19425）
PYTHONPATH=src python3 -m cableway_ops_rag.cli serve --host 0.0.0.0 --port 8000
```

## HTTP 接口清单

- `GET /healthz`：服务健康检查与当前激活规程版本号、`config_hash`
- `GET /routes`：接口路由清单
- `POST /api/lexer/normalize`：多轮追问清洗与偏移还原
- `POST /api/acl/prune`：持证岗位前置权限裁剪与重叠窗检测
- `POST /api/acl/catalog`（别名 `/api/acl/adjudicate`、`/api/acl/overlap`、`/api/authz/catalog` 等）：返回当前可查规程清单、本次持证状态快照、逐条款重叠裁决与可复验的放行回执
- `POST /api/acl/credential-state`（别名 `/api/acl/credentials/state`）：登记权威技师状态或执行 suspend/reinstate/demote/revoke_endorsement/add_endorsement，世代单调递增并失效该技师裁决缓存
- `GET /api/acl/credential-states`：查看权威状态、状态事件与临时提级授权单
- `POST /api/acl/grants` / `POST /api/acl/grants/revoke`：登记/撤销临时提级授权单
- `POST /api/acl/release/revalidate`：对旧检索结果放行回执按当前持证状态与激活版本重新裁决（硬失效返回 403，降级/撤签注逐条过滤）
- `POST /api/revisions/resolve`：修订链消环与废止条文过滤
- `POST /api/rag/ask`：完整检修核对单检索、OOD 拒答与溯源落账（响应内嵌 `regulation_catalog` 规程清单与本次持证状态戳，候选池经重叠裁决）
- `POST /api/editions/publish`：乐观锁发布新版本规程并广播缓存失效
- `POST /api/editions/rollback`：安全回切至指定历史规程版本
- `GET /api/ledger/entries`：查看哈希链台账及完整性校验结果
- `POST /api/ledger/export`：原子导出台账 JSON 快照
- `POST /api/eval/run`：运行离线检索与零泄漏率评测
