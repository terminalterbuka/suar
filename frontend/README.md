# Suar Frontend

SvelteKit + TypeScript single-page app (Tailwind CSS, shadcn-svelte), built with
`@sveltejs/adapter-static` and served by the Go backend from `SUAR_WEB_DIR`.

The frontend only consumes the REST API (`/api/v1`); it holds no business logic.

Node.js is not required on the host. See `../docs/DEVELOPMENT.md` for the
containerized workflow (`../scripts/check.sh`, `../scripts/dev-frontend.sh`).

```sh
npm ci
npm run check   # svelte-check (types)
npm test        # vitest unit tests
npm run build   # static output in ./build
```
