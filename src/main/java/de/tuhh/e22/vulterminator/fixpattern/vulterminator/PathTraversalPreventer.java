package de.tuhh.e22.vulterminator.fixpattern.vulterminator;

import de.tuhh.e22.vulterminator.ast.ITree;
import de.tuhh.e22.vulterminator.fixpattern.context.ContextReader;
import de.tuhh.e22.vulterminator.fixpattern.tbar.StatementInserter;
import de.tuhh.e22.vulterminator.utils.Checker;

import java.util.List;

public class PathTraversalPreventer extends StatementInserter {

    @Override
    public void generatePatches() {
        ITree suspCodeTree = this.getSuspiciousCodeTree();
        ContextReader.readAllVariablesAndFields(suspCodeTree, allVarNamesMap, varTypesMap, allVarNamesList, sourceCodePath, dic);

        String suspCode = suspJavaFileCode.substring(suspCodeStartPos, suspCodeEndPos);

        // Check if a new File object is created for the child file/directory
        boolean isVariableDeclaration = Checker.isVariableDeclarationStatement(suspCodeTree.getType());
        boolean isAssigment = Checker.isExpressionStatement(suspCodeTree.getType()) && !suspCodeTree.getChildren().isEmpty() && Checker.isAssignment(suspCodeTree.getChild(0).getType());
        if (isVariableDeclaration || isAssigment) {
            ITree childFileNode = null, instantiationNode = null;
            if (isVariableDeclaration) {
                // find ITree index of File type
                int idx = 0;
                while (idx < suspCodeTree.getChildren().size()) {
                    ITree child = suspCodeTree.getChild(idx);
                    if (Checker.isSimpleType(child.getType()) && ("File".equals(child.getLabel()) || "java.io.File".equals(child.getLabel())))
                        break;
                    idx++;
                }

                if (idx < suspCodeTree.getChildren().size()) {
                    ITree rhsChild = suspCodeTree.getChild(idx + 1);
                    if (Checker.isVariableDeclarationFragment(rhsChild.getType())) {
                        childFileNode = rhsChild.getChild(0);
                        instantiationNode = rhsChild.getChild(1);
                    }
                }
            } else {
                ITree assignment = suspCodeTree.getChild(0);
                childFileNode = assignment.getChild(0);
                instantiationNode = assignment.getChild(2);
            }

            if (childFileNode != null && instantiationNode != null) {
                if (allVarNamesMap.containsKey("File") &&
                        (allVarNamesMap.get("File").contains(childFileNode.getLabel())
                                || allVarNamesMap.get("File").contains("this." + childFileNode.getLabel()))) {
                    List<String> instantiationArgs = ContextReader.getMIArgumentList(instantiationNode);

                    for (String parentFileName : instantiationArgs) {
                        if (allVarNamesMap.get("File").contains(parentFileName)) {
                            // Exception types: IllegalArgumentException,
                            String fixedCodeStr = suspCode + "\n\t"
                                    + String.format("if (!%s.toPath().normalize().startsWith(%s.toPath().normalize())) {\n\t", childFileNode.getLabel(), parentFileName)
                                    + String.format("    throw new %s(\"Path traversal prevented\");\n\t", "IOException")
                                    + "}";
                            generatePatch(fixedCodeStr);
                            break;
                        }
                    }
                }
            }
        }
        // Prevent Partial Path Traversal: https://codeql.github.com/codeql-query-help/java/java-partial-path-traversal/
        else if (suspCode.contains(".getCanonicalPath()") && suspCode.contains(".startsWith(")) {
            // Improve the path traversal check if exists
            // Use .toPath().normalize() instead of .getCanonicalPath()
            String fixedCodeStr = suspCode.replace(".getCanonicalPath()", ".toPath().normalize()");
            generatePatch(fixedCodeStr);
        }

        // Add '/' before and after to the path string to prevent path traversal
        List<ITree> children = suspCodeTree.getDescendants();
        String pathVar = null;
        for (ITree child : children) {
            if (allVarNamesMap.containsKey("String") && allVarNamesMap.get("String").contains(child.getLabel())) {
                pathVar = child.getLabel();
                break;
            }
        }

        if (pathVar == null) return;

        String fixedCode1 = String.format("if (!%s.endsWith(\"/\")) %s = %s + \"/\";", pathVar, pathVar, pathVar);
        String fixedCode2 = String.format("if (!%s.startsWith(\"/\")) %s = \"/\" + %s;", pathVar, pathVar, pathVar);

        if (Checker.isReturnStatement(suspCodeTree.getType())) {
            this.generatePatch(fixedCode2 + "\n\t" + suspCode);
            this.generatePatch(fixedCode1 + "\n\t" + suspCode);
        } else {
            this.generatePatch(suspCode + "\n\t" + fixedCode1);
            this.generatePatch(suspCode + "\n\t" + fixedCode2);
        }
    }

    @Override
    public String getName() {
        return "Heuristic:" + super.getName();
    }
}
