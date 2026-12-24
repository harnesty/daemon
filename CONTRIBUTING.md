# Contributing to the Harnesty daemon

You can send a change to this repository as a pull request.

## Each commit needs a sign-off

Each commit in a pull request must carry a Developer Certificate of Origin sign-off. The sign-off is one line at the end of the commit message:

```text
Signed-off-by: Your Name <you@example.com>
```

`git commit -s` adds the line. The name and the address must be yours, and they must agree with the commit author.

With the sign-off, you state that you agree to the Developer Certificate of Origin, version 1.1, as published at https://developercertificate.org/: you wrote the change, or you have the right to send it under the licence of this repository, and you agree that the change and your sign-off are recorded in public.

We check each pull request for the sign-off, and we do not take a commit without a valid one. To repair a commit, add the sign-off (for example, `git commit --amend -s`) and push again.

## How a change reaches a release

This repository is a mirror. The Harnesty monorepo holds the source, and each release overwrites the `main` branch here with the monorepo's copy. So a change merges in two steps:

1. A person at Harnesty reads your pull request here.
2. If the change is accepted, that person applies it to the monorepo and closes the pull request. The next release then publishes the change here.

Nobody pushes to `main` or to a release tag directly. Only the release process can write them.

## Tests

The tests of the daemon are in the monorepo, and this repository does not hold them. We run them on your change before it merges there.

## Licence of a contribution

A contribution is licensed under the Apache License, Version 2.0, the licence in `LICENSE`.
