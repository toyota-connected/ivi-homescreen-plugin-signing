// Copyright 2026 Toyota Connected North America
// SPDX-License-Identifier: Apache-2.0

#ifndef TOOLS_CLI_H_
#define TOOLS_CLI_H_

namespace homescreen::signing {

// Argv-style entry points exposed by the signing_core library so they
// can be exercised from unit tests without forking the executables.
// Each returns a process exit code (0 = success, 1 = internal error,
// 2 = bad args / signature mismatch).
int RunKeygenCli(int argc, char** argv);
int RunSignPluginCli(int argc, char** argv);

}  // namespace homescreen::signing

#endif  // TOOLS_CLI_H_
