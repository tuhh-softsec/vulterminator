package de.tuhh.e22.vulterminator.fixpattern.vulterminator;

import de.tuhh.e22.vulterminator.ast.ITree;
import de.tuhh.e22.vulterminator.fixpattern.context.ContextReader;
import de.tuhh.e22.vulterminator.fixpattern.tbar.StatementInserter;
import de.tuhh.e22.vulterminator.utils.Checker;

public class SecureTempFileEnforcer extends StatementInserter {
    @Override
    public void generatePatches() {
        ITree suspCodeTree = this.getSuspiciousCodeTree();
        ContextReader.readAllVariablesAndFields(suspCodeTree, allVarNamesMap, varTypesMap, allVarNamesList, sourceCodePath, dic);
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

            if (childFileNode == null || !allVarNamesMap.containsKey("File") ||
                    (!allVarNamesMap.get("File").contains(childFileNode.getLabel())
                            && !allVarNamesMap.get("File").contains("this." + childFileNode.getLabel()))) return;

            if (instantiationNode != null && !instantiationNode.getLabel().startsWith("File.createTempFile")
                    && !instantiationNode.getLabel().startsWith("java.io.File.createTempFile")) return;

            String tempFilePrefix = instantiationNode.getChild(1).getChild(0).getLabel();

            boolean isTempDirectory = false;
            int suspCodeTreeIdx = suspCodeTree.getParent().getChildPosition(suspCodeTree);
            for (int i = suspCodeTreeIdx + 1; i < suspCodeTree.getParent().getChildren().size(); i++) {
                ITree siblingNode = suspCodeTree.getParent().getChild(i);
                if (siblingNode.getLabel().contains(childFileNode.getLabel() + ".mkdir")) {
                    isTempDirectory = true;
                    break;
                }
            }

            String codePart1 = this.getSubSuspiciouCodeStr(suspCodeStartPos, instantiationNode.getPos());
            String codePart2 = this.getSubSuspiciouCodeStr(instantiationNode.getEndPos(), suspCodeEndPos);
            String newInstantiationCode = "java.nio.file.Files." + (isTempDirectory ? "createTempDirectory" : "createTempFile") + "(" + tempFilePrefix + ").toFile()";

            String fixedCodeStr = codePart1 + newInstantiationCode + codePart2;
            this.generatePatch(fixedCodeStr);
        }
    }

    @Override
    public String getName() {
        return "Heuristic:" + super.getName();
    }
}
