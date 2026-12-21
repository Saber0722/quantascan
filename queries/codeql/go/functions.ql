/**
 * @name QuantaScan: functions and entry points
 * @kind table
 * @id quantascan/go/functions
 */

import go

predicate handler(FuncDef f) {
  exists(Parameter p | p = f.getAParameter() |
    p.getType().getName() = "ResponseWriter" or
    p.getType().(PointerType).getBaseType().getName() = "Context" and
    p.getType().(PointerType).getBaseType().getPackage().getName() = "gin"
  )
}

string fname(FuncDef f) {
  result = f.(FuncDecl).getName() or
  result = f.(MethodDecl).getReceiverBaseType().getName() + "." + f.(MethodDecl).getName() or
  not f instanceof FuncDecl and result = "func literal"
}

string kind(FuncDef f) {
  if handler(f)
  then result = "handler"
  else
    if f.(FuncDecl).getName() = ["main", "init"]
    then result = "main"
    else
      if f.(FuncDecl).getName().regexpMatch("[A-Z].*")
      then result = "public"
      else result = ""
}

from FuncDef f, string file
where file = f.getFile().getRelativePath()
select file, f.getLocation().getStartLine() as start, f.getLocation().getEndLine() as end,
  fname(f) as name, kind(f) as entry
