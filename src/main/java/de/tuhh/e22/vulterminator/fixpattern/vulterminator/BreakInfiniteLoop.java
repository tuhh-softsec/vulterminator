package de.tuhh.e22.vulterminator.fixpattern.vulterminator;

import de.tuhh.e22.vulterminator.ast.ITree;
import de.tuhh.e22.vulterminator.fixpattern.tbar.ChangeCondition;
import de.tuhh.e22.vulterminator.utils.Checker;

import java.util.List;
import java.util.Map;

public class BreakInfiniteLoop extends ChangeCondition {
    @Override
    public void generatePatches() {
        ITree suspTree = this.getSuspiciousCodeTree();
        ITree parent = suspTree;

        while (parent != null
                && !Checker.isWhileStatement(parent.getType())
                && !Checker.isForStatement(parent.getType())
                && !Checker.isEnhancedForStatement(parent.getType())) {
            parent = parent.getParent();
        }
        if (parent == null) return;

        if (parent.toShortString().equals(suspTree.toShortString())) { // the whole loop is faulty
            String suspCode = this.getSuspiciousCodeStr();
            if (suspCode.endsWith("}")) {
                String fixedCode = suspCode.substring(0, suspCode.length() - 1) + "break;\n\t}";
                this.generatePatch(fixedCode);
            }
        }

        this.ignoreOtherMethods = true;
        Map<ITree, Integer> allPredicateExps = identifyPredicateExpressions();
        List<String> predicateExps = allPredicateExps.keySet().stream().map(ITree::getLabel)
                .limit(20)
                .toList();

        this.generateGenericPatch(this.getSuspiciousCodeTree(),
                "if (<mask0>) {\n"
                        + "break;\n"
                        + "}\n"
                        + this.getSuspiciousCodeStr(), predicateExps
        );

        this.generateGenericPatch(this.getSuspiciousCodeTree(),
                "if (<mask0>) {\n"
                        + "continue;\n"
                        + "}\n"
                        + this.getSuspiciousCodeStr(), predicateExps
        );

        this.generateGenericPatch2(this.getSuspiciousCodeTree(),
                "if (<mask0>) {\n"
                        + "throw new <mask1>(\"vulnerability prevented\");\n"
                        + "}\n"
                        + this.getSuspiciousCodeStr(), predicateExps
        );
    }

    @Override
    public String getName() {
        return "Generic:" + super.getName();
    }

    @Override
    public String getPatternId() {
        return "BreakInfiniteLoop";
    }
}
