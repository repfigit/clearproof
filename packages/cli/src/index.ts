#!/usr/bin/env node
import { Command } from 'commander';
import { apiKeysCommand } from './commands/api-keys.js';
import { auditCommand } from './commands/audit.js';
import { bilateralCommand } from './commands/bilateral.js';
import { custodySignCommand } from './commands/custody-sign.js';
import { doctorCommand } from './commands/doctor.js';
import { counterpartyCommand } from './commands/counterparty.js';
import { authorizeCurrentCommand } from './commands/authorize-current.js';
import { observationCommand } from './commands/observation.js';
import { inspectCurrentCommand } from './commands/inspect-current.js';
import { investigationCommand } from './commands/investigation.js';
import { policyCommand } from './commands/policy.js';
import { quorumCommand } from './commands/quorum.js';
import { rescreenCommand } from './commands/rescreen.js';
import { demoCommand } from './commands/demo.js';
import { proveCommand } from './commands/prove.js';
import { verifyHistoryCommand } from './commands/verify-history.js';
import { verifyPackCommand } from './commands/verify-pack.js';
import { verifyCommand } from './commands/verify.js';
import { sandboxCommand } from './commands/sandbox.js';
import { helpCommand } from './commands/help.js';
import { recipesCommand } from './commands/recipes.js';
import { explainCommand } from './commands/explain.js';
import { reportCommand } from './commands/report.js';

const pkg = require('../package.json');

const program = new Command();

program
  .name('clearproof')
  .description('Clearproof CLI: pilot-transfer-v3 commands that call an operator API or review files offline, plus local proving for the legacy 16-signal demo profile')
  .version(pkg.version);

program.addCommand(apiKeysCommand);
program.addCommand(auditCommand);
program.addCommand(bilateralCommand);
program.addCommand(custodySignCommand);
program.addCommand(doctorCommand);
program.addCommand(counterpartyCommand);
program.addCommand(authorizeCurrentCommand);
program.addCommand(observationCommand);
program.addCommand(inspectCurrentCommand);
program.addCommand(investigationCommand);
program.addCommand(policyCommand);
program.addCommand(quorumCommand);
program.addCommand(rescreenCommand);
program.addCommand(demoCommand);
program.addCommand(proveCommand);
program.addCommand(verifyCommand);
program.addCommand(verifyHistoryCommand);
program.addCommand(verifyPackCommand);
program.addCommand(sandboxCommand);
program.addCommand(helpCommand);
program.addCommand(recipesCommand);
program.addCommand(explainCommand);
program.addCommand(reportCommand);

program.parseAsync().catch((error: unknown) => {
  console.error(error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
});
