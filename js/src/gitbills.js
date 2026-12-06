#!/usr/bin/env node
// The gitbills bin (W78-RT INFO 1): the valun CLI named gitbills, whatever path it runs from. npm's Windows shim
// (gitbills.cmd) starts node with the script's own path, which for a bin pointing at cli.js named cli.js, so gitbills ran
// as valun there; this script always passes brand gitbills (--brand valun still names it valun).
import {runCli} from './cli.js';

process.exitCode = await runCli(process.argv.slice(2), {brand: 'gitbills'});
