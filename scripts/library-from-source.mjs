// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// `node --import ./scripts/library-from-source.mjs demo/server.ts` runs the demo against the
// library's TypeScript sources rather than its unbuilt dist, for the demo's tests.

import { registerHooks } from 'node:module';

const source = new URL('../packages/gnap-caep-risc-nodejs/src/index.ts', import.meta.url).href;

registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === 'gnap-caep-risc-nodejs') return { url: source, shortCircuit: true };
    return nextResolve(specifier, context);
  },
});
