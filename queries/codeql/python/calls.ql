/**
 * @name QuantaScan: resolved call edges
 * @kind table
 * @id quantascan/python/calls
 */

import python
import semmle.python.dataflow.new.internal.DataFlowDispatch as D

/** Start line of the caller scope; module and class bodies count as line 0 ("import time"). */
int scopeLine(Scope s) {
  if s instanceof Function then result = s.getLocation().getStartLine() else result = 0
}

from CallNode call, Function target, Scope caller, string cfile, string tfile
where
  D::resolveCall(call, target, _) and
  caller = call.getScope() and
  cfile = caller.getLocation().getFile().getRelativePath() and
  tfile = target.getLocation().getFile().getRelativePath()
select cfile, scopeLine(caller) as cline, tfile, target.getLocation().getStartLine() as tline
