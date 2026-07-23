# npm SDK release runbook

## Release contract

- npm package: `@trustplane/auth-sdk`
- Release tag: `v0.2.2`
- Package version: `0.2.2`
- Stable npm dist-tag: `latest`

The release tag must be an annotated, GPG-signed tag made by `Medh Mesh <maintainer@trustplane.dev>` with fingerprint `6F46FDF8F73DDBAAAF5DEBA1FAB81A8805C362CA`. It must target the exact current `main` commit and `package.json` and `package-lock.json` must already contain the matching package version.

`.github/workflows/release-npm.yml` verifies that signed tag with the checked-in public key, runs tests and package smoke checks, and publishes the exact tagged tarball. It never creates commits or tags.

## One-time npm configuration

Configure npm Trusted Publishing for:

- package: `@trustplane/auth-sdk`
- owner/repository: `trustplane-dev/trustplane-auth-sdk-js`
- workflow: `release-npm.yml`
- ref: `main`

The workflow requires Node.js `22.14.0`, npm `>=11.5.1`, `id-token: write`, and publishes with provenance. Do not use a long-lived npm token for routine releases.

## Release procedure

1. Include the intended stable package version in a reviewed, signed change and merge it to `main` after checks pass.
2. From that exact `main` commit, create, verify, and push the signed tag:

   ```sh
   git tag -s v0.2.2 -m "TrustPlane Auth TypeScript SDK v0.2.2"
   git tag -v v0.2.2
   git push origin v0.2.2
   ```

3. Dispatch `release-npm.yml` from `main` with `version=v0.2.2` and `publish_package=false` to run release readiness.
4. After the successful readiness run, dispatch it again with `publish_package=true`.
5. Verify `npm view @trustplane/auth-sdk@0.2.2` and a clean-install import before updating public docs.

Never overwrite an npm version or release tag. Correct a published package in a new semver release.
