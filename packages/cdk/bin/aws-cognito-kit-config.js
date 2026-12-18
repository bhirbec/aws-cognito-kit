#!/usr/bin/env node
const { main } = require('../dist/config');

process.exitCode = main(process.argv.slice(2), {
  write: (text) => process.stdout.write(text),
  error: (text) => process.stderr.write(text),
});
