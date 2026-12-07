# 景区高山索道检修规程对话检索与持证岗位权限失效 设计文档

## 1. 项目定位与核心目标
- 应用领域：AI/ML - 搜索与推荐
- 工程定位：基于 Python 3.11 纯标准库构建的高山索道检修规程对话检索与持证岗位权限控制系统，集成 SQLite WAL 乐观锁规程发版回切、配置指纹跨模块失效传播与 SHA-256 哈希链审计台账。
- 目标场景：景区高山索道检修技师围绕抱索器、运载索与液压制动提出多轮追问时，系统在检索前置阶段依据特种设备持证等级与 UTC 有效期裁剪规程池，过滤已废止或修订替代条文后输出逐句可溯源的检修核对单，并自动拒答分布外咨询。

## 2. 系统模块划分与调用入口
| 子系统模块 | 核心职责 | 对外入口 | 核心实现 | 测试套件 |
|---|---|---|---|---|
| `grip_dialog_lexer` | 多轮追问清洗、全半角与零宽剥离及字符/UTF-8偏移还原 | `POST /api/lexer/normalize` | `src/cableway_ops_rag/grip_dialog_lexer/service.py` | `tests/test_grip_dialog_lexer.py` |
| `license_acl_pruner` | 检索前置持证等级 ACL 裁剪与半开 UTC 窗口校验 | `POST /api/acl/prune` | `src/cableway_ops_rag/license_acl_pruner/service.py` | `tests/test_license_acl_pruner.py` |
| `ropeway_rev_resolver` | 修订链 Tarjan 强连通消环为 DAG 与废止条文阻断 | `POST /api/revisions/resolve` | `src/cableway_ops_rag/ropeway_rev_resolver/service.py` | `tests/test_ropeway_rev_resolver.py` |
| `cable_clause_fuser` | BM25 词项与工况特征向量 RRF 尺度不变多路融合 | `POST /api/rag/ask` | `src/cableway_ops_rag/cable_clause_fuser/service.py` | `tests/test_cable_clause_fuser.py` |
| `lift_ground_check` | Helmholtz 自由能 OOD 拒答与逐句引文溯源校验 | `POST /api/rag/ask` | `src/cableway_ops_rag/lift_ground_check/service.py` | `tests/test_lift_ground_check.py` |
| `ropeway_edition_vault` | WAL 乐观锁发版/废止/回切与 `config_hash` 广播失效 | `POST /api/editions/publish` | `src/cableway_ops_rag/ropeway_edition_vault/service.py` | `tests/test_ropeway_edition_vault.py` |
| `cable_cite_ledger` | SHA-256 哈希链检修核对单台账与 `os.replace` 原子导出 | `GET /api/ledger/entries` | `src/cableway_ops_rag/cable_cite_ledger/service.py` | `tests/test_cable_cite_ledger.py` |
| `lift_rag_eval` | Recall@K、引文可溯率与越权零泄漏率安全离线评测 | `CLI eval` / `POST /api/eval/run` | `src/cableway_ops_rag/lift_rag_eval/service.py` | `tests/test_lift_rag_eval.py` |
| `authz_catalog`（别名 `overlap_adjudicator`/`authz_overlap_adjudicator`/`regulation_catalog`/`acl_catalog`） | 对话规程清单+持证状态戳、临时提级/常规规则与新版/旧规重叠的确定性裁决、技师状态世代、旧结果复验与发版裁决失效 | `POST /api/acl/catalog`、`/api/acl/credential-state`、`/api/acl/grants`、`/api/acl/release/revalidate`、`CLI catalog` | `src/cableway_ops_rag/authz_catalog/service.py` | `tests/test_authz_catalog_adjudication.py` |

## 3. 关键边界条件与防错设计
| 边界场景 | 潜在风险 | 本项目设计策略 | 代码实现 | 验证测试 |
|---|---|---|---|---|
| 追问混入全半角、零宽符与组合字符 | 文本归一化后切片回原文发生字符或字节错位 | 构建逐字符 `(raw_char_start, raw_char_end, raw_byte_start, raw_byte_end)` 映射表并精确还原切片 | `src/cableway_ops_rag/grip_dialog_lexer/service.py` | `tests/test_grip_dialog_lexer.py::TestGripDialogLexer::test_zero_width_and_emoji_byte_offset_restoration` |
| 持证到期边缘与混杂时区策略窗 | 闭区间误判或 `Z`/`+08:00` 偏差造成过期放行或重叠漏检 | 统一折算 UTC 纪元秒并按 `[start, end)` 严格半开校验，同时扫描同子系统重叠窗口 | `src/cableway_ops_rag/license_acl_pruner/service.py` | `tests/test_license_acl_pruner.py::TestLicenseAclPruner::test_half_open_utc_boundary_and_window_overlap` |
| 规程修订链存在自环或交叉互引环 | 递归或拓扑解析陷入死循环导致检索挂起 | 执行迭代版 Tarjan 强连通分量扫描，按确定性时间戳拆解弱边为 DAG 并阻断废止条文 | `src/cableway_ops_rag/ropeway_rev_resolver/service.py` | `tests/test_ropeway_rev_resolver.py::TestRopewayRevResolver::test_tarjan_scc_cycle_breaking_and_revoked_block` |
| 异构召回通道数值量纲差异悬殊 | BM25 分值放大后直接吞没工况特征向量排序 | 采用仅依赖通道排名的 RRF 倒数秩融合与稳定平局排序，保证尺度不变性 | `src/cableway_ops_rag/cable_clause_fuser/service.py` | `tests/test_cable_clause_fuser.py::TestCableClauseFuser::test_rrf_scale_invariance_across_channel_scaling` |
| 非索道旅游咨询或无证据生成诱导 | 模型在低证据状态下编造检修步骤或引用失效条文 | 温度缩放校准结合 Helmholtz 自由能阈值拒答，并逐句校验引文版号与词项重合度 | `src/cableway_ops_rag/lift_ground_check/service.py` | `tests/test_lift_ground_check.py::TestLiftGroundCheck::test_helmholtz_ood_rejection_and_ece_reduction` |
| 并发发版与下线废止时版本冲突 | 陈旧请求覆盖新规程或下游缓存继续提供旧条文 | `BEGIN IMMEDIATE` 事务校验 `expected_version`，同步广播新 `config_hash` 失效三处缓存 | `src/cableway_ops_rag/ropeway_edition_vault/service.py` | `tests/test_end_to_end.py::TestEndToEndCablewayRag::test_edition_revocation_broadcast_invalidates_all_caches` |
| 越权查询或空标注评测集合 | `0/0` 除零异常或隐蔽泄露越权召回候选 | 空相关集与零句输出分桶独立统计，同时严格核查召回列表与引文列表零越权命中 | `src/cableway_ops_rag/lift_rag_eval/service.py` | `tests/test_lift_rag_eval.py::TestLiftRagEval::test_empty_relevant_and_zero_hit_safe_metrics` |
| 临时提级与常规规则重叠，从严会耽误抢修 | 若只按基础等级从严拒绝，四小时紧急提级单形同虚设 | 提级单作为时间/子系统/站点/条款 scope 内的能力层参与角色 max 合并，放行原因留痕 `ALLOWED_VIA_TEMPORARY_ELEVATION` 并产出重叠诊断；提级不绕过证件有效性与签注硬门禁 | `src/cableway_ops_rag/authz_catalog/service.py::OverlapAdjudicator` | `tests/test_authz_catalog_adjudication.py::TestOverlapAdjudicator::test_temporary_elevation_adjudicates_emergency_release` |
| 新版放宽但过渡期旧规则仍限制 | 直接采用新版会放出旧规仍约束的条款 | 旧版规则以 `LegacyRuleLayer` 在半开过渡窗内作为限制层参与角色 max 并集，决定性限制来自旧层时判 `LEGACY_RULE_OVERLAP_RESTRICTION`，到达 `overlap_until` 边界自动解除 | `src/cableway_ops_rag/authz_catalog/service.py::OverlapAdjudicator` | `tests/test_authz_catalog_adjudication.py::TestOverlapAdjudicator::test_legacy_overlap_union_keeps_relaxed_new_clause_restricted` |
| 证件到期/停权后旧检索结果被再次展示 | 旧清单/旧核对单脱离当前持证状态继续放行 | 每份清单签发绑定指纹与世代的 `IssuedRelease`；复验先过硬门禁（到期/停权整单 403），发版 `config_hash` 变化使旧裁决立即失效，降级/撤签注则对旧候选逐条重裁过滤 | `src/cableway_ops_rag/authz_catalog/service.py::AuthzCatalogService::revalidate_release` | `tests/test_authz_catalog_adjudication.py::TestReleaseRevalidation` |
| 技师降级或撤销签注后仍进入候选 | 请求体携带旧凭证或 ACL 缓存按 tech_id 复用旧裁决 | 权威 `CredentialStateRegistry` 世代单调递增并优先于请求凭证；ACL 缓存键加入凭证指纹；状态变更主动清除该技师裁决缓存；`ask` 候选池以裁决结果为准 | `src/cableway_ops_rag/authz_catalog/service.py::CredentialStateRegistry`、`license_acl_pruner/service.py::credential_fingerprint` | `tests/test_authz_catalog_adjudication.py::TestEngineCatalogAndDialogIntegration::test_registered_demotion_flows_into_ask_candidate_pool` |
| 发版更新岗位规则后旧权限裁决存活 | 新 `config_hash` 只清了三个旧缓存目标，新裁决缓存可能残留 | 裁决器作为 ACL pruner 的失效监听器，vault 广播调用 pruner `invalidate_edition` 时扇出清空裁决缓存（广播目标键仍为原三模块，既有契约不变）；旧放行回执复验时按 `config_hash` 不匹配拒绝 | `src/cableway_ops_rag/rag_service.py::CablewayOpsRagEngine`、`authz_catalog/service.py::OverlapAdjudicator::invalidate_edition` | `tests/test_authz_catalog_adjudication.py::TestEngineCatalogAndDialogIntegration::test_publish_fans_out_invalidation_to_adjudicator_and_voids_release` |

## 4. 核心一致性与工程不变式
- **版本单调与失效广播一致性**：`ropeway_edition_vault` 每次执行发版、条文废止或回切均在 SQLite WAL `BEGIN IMMEDIATE` 锁下严格递增版本号、写入 `sop_active_pointer` 与 `sop_invalidation_events`，并同步调用 `license_acl_pruner`、`ropeway_rev_resolver`、`cable_cite_ledger` 清理旧 `config_hash` 缓存。
- **前置权限裁剪与台账防篡改不变式**：未经 `license_acl_pruner` 放行或经 `ropeway_rev_resolver` 标为 `REVOKED`/`SUPERSEDED` 的条文绝不进入 `cable_clause_fuser`；每笔核对单与拒答记录按 `prev_hash` 串联写入 `cite_ledger_entries`，导出快照先写同目录临时文件再 `fsync` + `os.replace` 原子切换。
- **重叠裁决与权限失效不变式**：`authz_catalog` 在无临时提级/旧规则层时的合格集合与 `license_acl_pruner` 逐集合相等；提级只能在授权 scope 与半开窗内抬升角色，绝不能越过证件有效、未停权与站点/子系统签注硬门禁；任一限制源同时生效时角色要求取最大秩并集，新版不得在过渡重叠期静默丢弃旧限制。发版/回切的 `config_hash` 广播经 ACL pruner 监听器扇出清空裁决缓存；技师状态世代或凭证指纹变化使旧缓存键与旧放行回执不可复用，旧结果复验要么整单硬拒绝（证件失效/版本变化），要么逐条过滤失权条款，越权条款在任何路径下都不进入候选与引文。

## 5. 当前范围与运行边界
- 全栈基于 Python 3.11 标准库离线运行，无外部向量数据库、在线大模型接口或第三方运行时依赖。
- 已知非目标范围：不包含多节点分布式共识锁与实时传感器硬件总线采集，单机并发由 SQLite WAL 事务串行化保障。
