# Eutopia security

Two components, two directions: who reaches an instance, and what the harness carries out
with. Neither is a policy about what an agent may do — that is permission and approval, in
the execution layer.

| Component | Responsibility |
|:--|:--|
| `eutopia-access` | Decides whether a peer may reach this instance, and under which account |
| `eutopia-keyring` | Holds the harness's own credentials, which no other component may read |

Each has its own contract in [`docs/reference/`](docs/reference/), in English and Chinese,
with a record that keeps the two sides in step.

## Chinese

Eutopia 的安全：两个组件、两个方向——谁能到达一个实例，以及 harness 带出去的是什么。
两者也都不是关于智能体可以做什么的策略——那属于执行层的 permission 与 approval。

| 组件 | 职责 |
|:--|:--|
| `eutopia-access` | 决定一个对端能否到达本实例，以及以哪个账户到达 |
| `eutopia-keyring` | 保存 harness 自己的凭据，任何其他组件都读不到 |

每个组件在 [`docs/reference/`](docs/reference/) 有中英双语契约，并有记录文件保持两侧同步。
