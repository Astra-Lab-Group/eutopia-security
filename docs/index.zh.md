# Eutopia 安全

两个组件、两个方向：谁能到达一个实例，以及 harness 带出去的是什么。
两者也都不是关于智能体可以做什么的策略——那属于执行层的 permission 与 approval。

| 组件 | 职责 |
|:--|:--|
| [`eutopia-access`](reference/access.md) | 决定一个对端能否到达本实例，以及以哪个账户到达 |
| [`eutopia-keyring`](reference/keyring.md) | 保存 harness 自己的凭据，任何其他组件都读不到 |

每个组件在[参考](reference/)有中英双语契约，并有记录文件保持两侧同步。

## 凭据有三个域

凭据库不是一个池子：harness 只读的 harness 域、智能体写的智能体域、
以及标准字段属于用户的用户域。**域是路径，不是数据库**——
部署可以把它们放在一个库里，也可以放在三个里，而推荐的是分离。
