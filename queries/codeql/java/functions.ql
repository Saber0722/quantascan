/**
 * @name QuantaScan: callables and entry points
 * @kind table
 * @id quantascan/java/functions
 */

import java

predicate handler(Callable c) {
  exists(Annotation a | a = c.getAnAnnotation() |
    a.getType()
        .getName()
        .regexpMatch("(Request|Get|Post|Put|Patch|Delete)Mapping|GET|POST|PUT|DELETE|PATCH|Path|" +
            "Scheduled|EventListener|KafkaListener|RabbitListener|JmsListener|MessageMapping")
  )
  or
  c.getName().regexpMatch("do(Get|Post|Put|Delete|Filter)|service|doFilter") and
  c.getDeclaringType().getASupertype*().getName().regexpMatch("HttpServlet|Filter|GenericServlet")
}

predicate publicApi(Callable c) {
  c.isPublic() and
  (c.getDeclaringType().isPublic() or c.getDeclaringType().(NestedType).isPublic())
}

string kind(Callable c) {
  if handler(c)
  then result = "handler"
  else
    if c.(Method).hasName("main") and c.isStatic()
    then result = "main"
    else
      if publicApi(c) or c instanceof StaticInitializer
      then result = "public"
      else result = ""
}

from Callable c, string file
where c.fromSource() and file = c.getLocation().getFile().getRelativePath()
select file, c.getLocation().getStartLine() as start, c.getBody().getLocation().getEndLine() as end,
  c.getDeclaringType().getQualifiedName() + "." + c.getName() as name, kind(c) as entry
