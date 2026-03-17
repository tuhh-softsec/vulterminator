package de.tuhh.e22.vulterminator.fixpattern.tbar;

import de.tuhh.e22.vulterminator.ast.ITree;
import de.tuhh.e22.vulterminator.fixpattern.FixPattern;
import de.tuhh.e22.vulterminator.utils.Checker;

import java.util.List;

public class StatementRemover extends FixPattern {

    /*
     * SOFix	StateRemover
     * Fix pattern for UC_USELESS_OBJECT violations. delete the variable declaration statement.
     * Fix pattern for DL_SYNCHRONIZATION_ON_SHARED_CONSTANT violations.
     * FB	UCFUselessControlFlow
     * FB	UPMUncalledPrivateMethod
     * FixMiner DeleteStatement
     *
     * Delete a statement or a method.
     */

    @Override
    public void generatePatches() {
        ITree suspCodeTree = this.getSuspiciousCodeTree();
        int stmtType = suspCodeTree.getType();

        if (Checker.isSynchronizedStatement(suspCodeTree.getType())) {
            List<ITree> children = suspCodeTree.getChildren();
            ITree firstStatement = null;
            ITree lastStatement = null;
            for (ITree child : children) {
                if (Checker.isStatement(child.getType())) {
                    if (firstStatement == null) firstStatement = child;
                    lastStatement = child;
                }
            }
            if (firstStatement == null) return;
            int startPos = firstStatement.getPos();
            int endPos = lastStatement.getPos() + lastStatement.getLength();
            String code = this.getSubSuspiciouCodeStr(startPos, endPos);
            this.generatePatch(code);
        } else if (Checker.isIfStatement(suspCodeTree.getType())) {
            /*
             * FB	UCFUselessControlFlow
             *
             * Fix Pattern:
             * 1. DEL IfStatement@...
             * 2. DEL SwithStatement@...
             *
             */
            int endPos1 = 0;
            List<ITree> children = this.getSuspiciousCodeTree().getChildren();
            int size = children.size();
            ITree lastChild = children.get(size - 1);

            if ("ElseBody".equals(lastChild.getLabel())) {
                // Remove the control flow, but keep the statements in else block.
                List<ITree> subChildren = lastChild.getChildren();
                if (!subChildren.isEmpty()) {
                    endPos1 = subChildren.get(0).getPos();
                    ITree lastStmt = subChildren.get(subChildren.size() - 1);
                    int endPos2 = lastStmt.getPos() + lastStmt.getLength();

                    String fixedCodeStr1 = this.getSubSuspiciouCodeStr(endPos1, endPos2);
                    this.generatePatch(fixedCodeStr1);
                }
                lastChild = children.get(size - 2);
            }
            if ("ThenBody".equals(lastChild.getLabel())) {// Then block
                // Remove the control flow, but keep the statements in then block.
                List<ITree> subChildren = lastChild.getChildren();
                if (!subChildren.isEmpty()) {
                    endPos1 = subChildren.get(0).getPos();
                    ITree lastStmt = subChildren.get(subChildren.size() - 1);
                    int endPos2 = lastStmt.getPos() + lastStmt.getLength();

                    String fixedCodeStr1 = this.getSubSuspiciouCodeStr(endPos1, endPos2);
                    this.generatePatch(fixedCodeStr1);
                }
            }

            if (endPos1 == 0) {
                // No Statement in the control flow.
                return;
            }
        }

        if (!Checker.isReturnStatement(stmtType) && !Checker.isContinueStatement(stmtType)
                && !Checker.isBreakStatement(stmtType) && !Checker.isSwitchCase(stmtType)) {
            this.generatePatch("");
        }
    }

}
