/**
 * @name QuantaScan: resolved call edges (static target plus overriding implementations)
 * @kind table
 * @id quantascan/java/calls
 */

import java

from Call call, Callable caller, Callable target, string cfile, string tfile
where
  caller = call.getCaller() and
  (
    target = call.getCallee().getSourceDeclaration()
    or
    target.(Method).overrides+(call.getCallee().getSourceDeclaration())
  ) and
  target.fromSource() and
  caller.fromSource() and
  cfile = caller.getLocation().getFile().getRelativePath() and
  tfile = target.getLocation().getFile().getRelativePath()
select cfile, caller.getLocation().getStartLine() as cline, tfile,
  target.getLocation().getStartLine() as tline
