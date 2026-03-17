package de.tuhh.e22.vulterminator.fixpattern.vulterminator;

import de.tuhh.e22.vulterminator.ast.ITree;
import de.tuhh.e22.vulterminator.fixpattern.context.ContextReader;
import de.tuhh.e22.vulterminator.fixpattern.tbar.StatementRemover;
import de.tuhh.e22.vulterminator.patch.Patch;
import de.tuhh.e22.vulterminator.utils.Checker;

import java.util.Optional;

public class SensitiveInfoRemover extends StatementRemover {

    @Override
    public void generatePatches() {
        ITree suspCodeTree = this.getSuspiciousCodeTree();
        int treeType = suspCodeTree.getType();

        if (Checker.isMethodDeclaration(treeType)) {
            this.generatePatch("");

            ITree root = suspCodeTree;
            while (root != null && !Checker.isTypeDeclaration(root.getType())) {
                root = suspCodeTree.getParent();
            }

            if (root != null) {
                // Check if the method is an implementation from abstract method from superclass
                // If yes, the extension relationship should be also removed
                String classNamePath = ContextReader.readClassNameAndPath(root);
                String superClass = this.dic.findSuperClassName(classNamePath);

                if (superClass != null) {
                    String[] parts = superClass.split("\\.");
                    superClass = parts[parts.length - 1];

                    for (ITree child : root.getChildren()) {
                        if (superClass.equals(child.getLabel())) {
                            Patch patch = new Patch();
                            patch.setFixedCodeStr1("");

                            patch.setCoChangeStartPos(child.getPos() - 8);
                            patch.setCoChangeEndPos(child.getEndPos());
                            patch.setCoChangeFixedCodeStr("");
                            this.patchesList.add(patch);

                            break;
                        }
                    }
                }
            }
        } else {
            if (Checker.isReturnStatement(treeType) || Checker.isThrowStatement(treeType)) {
                Optional<ITree> infixExpr = suspCodeTree.getDescendants().stream()
                        .filter(t -> Checker.isInfixExpression(t.getType()) && t.getChildren().stream().filter(tt -> Checker.isStringLiteral(tt.getType())).count() > 0)
                        .findFirst();
                if (infixExpr.isPresent()) {
                    for (ITree child : infixExpr.get().getChildren()) {
                        if (Checker.isSimpleName(child.getType()) || Checker.isMethodInvocation(child.getType())) {
                            String codePart1 = this.getSubSuspiciouCodeStr(suspCodeStartPos, child.getPos());
                            String codePart2 = this.getSubSuspiciouCodeStr(child.getEndPos(), suspCodeEndPos);
                            String fixedCodeStr = codePart1 + "\"\"" + codePart2;
                            this.generatePatch(fixedCodeStr);
                        }
                    }
                }
            }

            super.generatePatches();
        }
    }

    @Override
    public String getName() {
        return "Heuristic:" + super.getName();
    }
}
