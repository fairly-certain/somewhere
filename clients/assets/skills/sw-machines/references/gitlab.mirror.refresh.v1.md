# gitlab.mirror.refresh.v1

Fetch the host's Git mirrors of every manifest repository from GitLab, cloning any that are absent, and name the repositories whose branches moved.

- Effect: repeatable_read.
- Use when: A base refresh or a guest needs commits pushed since the last scheduled refresh; the daemon also runs it every 15 minutes. Read `sw mcp read mirrors` for each mirror's state.
- Avoid when: A ticket branch pushed seconds ago: guests fetch it from GitLab directly when the mirror lacks it.
- Prerequisite, GitLab is reachable over SSH from this host (work VPN connected if required).

```sh
sw mcp call gitlab.mirror.refresh.v1 '{}' --key <key>
```
