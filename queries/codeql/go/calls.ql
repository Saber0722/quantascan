/**
 * @name QuantaScan: resolved call edges
 * @kind table
 * @id quantascan/go/calls
 */

import go

from CallExpr call, FuncDef caller, FuncDef target, string cfile, string tfile
where
  caller = call.getEnclosingFunction() and
  target = call.getTarget().getFuncDecl() and
  cfile = caller.getFile().getRelativePath() and
  tfile = target.getFile().getRelativePath()
select cfile, caller.getLocation().getStartLine() as cline, tfile,
  target.getLocation().getStartLine() as tline
