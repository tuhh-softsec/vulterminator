package de.tuhh.e22.vulterminator.fixpattern.vulterminator;

import de.tuhh.e22.vulterminator.ast.ITree;
import de.tuhh.e22.vulterminator.fixpattern.tbar.ChangeCondition;

import java.util.List;
import java.util.Map;

public class AddIf_Return extends ChangeCondition {
    @Override
    public void generatePatches() {
        this.ignoreOtherMethods = true;
        Map<ITree, Integer> allPredicateExps = identifyPredicateExpressions();
        List<String> predicateExps = allPredicateExps.keySet().stream().map(ITree::getLabel)
                .limit(20)
                .toList();

        this.generateGenericPatch2(this.getSuspiciousCodeTree(),
                "if (<mask0>) {\n"
                        + "return <mask1>;\n"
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
        return "AddIfAndReturn";
    }
}
