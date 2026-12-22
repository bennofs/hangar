import std/[os, osproc, strutils]
export os, osproc, strutils

proc run*(command: string, input = ""): string {.discardable.} =
  let (output, code) = execCmdEx(command, input = input)
  doAssert code == 0, command & " failed: " & output
  output.strip()

proc reject*(command: string) =
  let code = execCmdEx(command).exitCode
  doAssert code notin [0, 126, 127], "expected rejection: " & command
