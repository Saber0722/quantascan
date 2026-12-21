/**
 * @name QuantaScan: functions and entry points
 * @kind table
 * @id quantascan/python/functions
 */

import python

int endLine(Function f) {
  result =
    max(int l |
      l = f.getLocation().getEndLine() or
      exists(Stmt s | s.getScope() = f and l = s.getLocation().getEndLine()) or
      exists(Expr e | e.getScope() = f and l = e.getLocation().getEndLine())
    )
}

/** Decorators that register a function as a request handler, CLI command or task. */
predicate handlerDecorator(Function f) {
  exists(Expr d | d = f.getADecorator() |
    d.(Call).getFunc().(Attribute).getName().regexpMatch(
      "route|get|post|put|patch|delete|websocket|api_route|command|task|handler|listener|on_event"
    ) or
    d.(Attribute).getName().regexpMatch("command|task") or
    d.(Name).getId().regexpMatch("api_view|csrf_exempt|login_required|command")
  )
}

bindingset[n]
predicate publicName(string n) { not n.matches("\\_%") or n.regexpMatch("__\\w+__") }

/** Public at every level: module-level function, or method of a public module-level class. */
predicate publicApi(Function f) {
  publicName(f.getName()) and
  (
    f.getScope() instanceof Module
    or
    exists(Class c | f.getScope() = c and c.getScope() instanceof Module and publicName(c.getName()))
  )
}

string kind(Function f) {
  if handlerDecorator(f)
  then result = "handler"
  else
    if f.getName() = "main"
    then result = "main"
    else
      if publicApi(f)
      then result = "public"
      else result = ""
}

from Function f, string file
where file = f.getLocation().getFile().getRelativePath()
select file, f.getLocation().getStartLine() as start, endLine(f) as end, f.getQualifiedName() as name,
  kind(f) as entry
