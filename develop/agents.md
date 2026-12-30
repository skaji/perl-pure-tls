# Coordinating implementation and tests

The project owner welcomes parallel implementation and testing by subagents.
The lead agent owns the end-to-end result, makes design decisions, reviews
the combined changes and reports progress. Follow the [working conventions
and permissions](README.md#working-conventions) in every checkout.

## Plan one observable result at a time

Pick the next unchecked result from the [roadmap](roadmap.md) and
[history](history.md). Write down what must pass and what must fail. Agree on
the Perl interface before splitting work, including argument order, raw bytes
versus hex, ownership of state, error behavior and limits.

A useful default is a lead and two subagents. One implements a component and
runs focused tests. The other independently builds tests from published vectors
or an external peer. Add a third for a separate component with a settled
interface or for a fresh review of the integrated diff. Keep small edits and
tightly coupled decisions with the lead. If fewer agents are available, do
the same checks sequentially.

### Example assignments

| Owner | Work | Evidence |
| --- | --- | --- |
| Adapter maintainer | Update the Rust adapter or Perl command protocol | Error reporting, partial I/O and handle lifetime tests |
| Build maintainer | Rebuild target libraries with the locked dependencies | Exports, minimum libc and byte comparison with a clean rebuild |
| Integration tester | Exercise the packed script and HTTP adapter | Verified transfers and no HTTP traffic after failed authentication |

For a new handshake profile, keep rustls responsible for authentication
and protocol negotiation. Test the resulting behavior against an
independent server. For dependency updates, check changes in certificate
policy, runtime requirements, license notices, size and startup cost.

## Keep concurrent edits isolated

Give each agent a short assignment with the repository, absolute checkout
path, base commit, writable files, interfaces, test commands and completion
criteria. Assign one writer per file. The lead owns shared configuration,
dependency metadata, public API changes and the development log. Raise changes
to a shared contract with the lead before continuing dependent work.

For small disjoint edits, share the feature checkout. Only the lead stages
and commits there. For independent changes that need different branches or
isolated test runs, the lead creates a separate Git worktree and local branch
per writer from the same recorded base. Each writer stays in its assigned
worktree and may commit there with the project trailer. The lead integrates
reviewed commits on the feature branch. Never switch another agent's branch
or discard unrelated changes.

Use per-process Perl selection, temporary directories and ephemeral loopback
ports. Coordinate installations and changes to the shared container through
the lead. Only the lead merges into default branches, pushes or manages PRs.

## Integrate and hand off

1. Each agent returns its file list or commits, test commands, interpreter
   versions, outcomes, skipped checks and outstanding assumptions.
2. The lead reviews the diff, including test expectations and failure paths.
   For security-sensitive changes, request a second review from someone
   other than the implementer when available. Resolve findings before merging.
3. Run syntax checks and the full offline suite on the integrated tree with
   tinyenv Perl 5.24 and 5.44. Check the [runtime dependencies](README.md#runtime-dependencies)
   with Perl::Standalone::Native and the modules bundled with each Perl.
   For HTTP::Tiny changes,
   run both suites and the loopback test with the local TLS checkout first
   on the Perl library path. Report live checks separately.
4. Record the result, remaining gaps and next task in `develop/history.md`.
   If interrupted, include the base, active branches, worktree paths and any
   uncommitted work. On resumption, verify Git status in each checkout before
   reassigning work.
5. Follow the [Git workflow](README.md#development-workflow-and-permissions).
   Remove temporary worktrees only after checking that their work is
   integrated and the checkouts are clean.
