package de.tuhh.e22.vulterminator.fixpattern.vulterminator;

import de.tuhh.e22.vulterminator.ast.ITree;
import de.tuhh.e22.vulterminator.fixpattern.context.ContextReader;
import de.tuhh.e22.vulterminator.fixpattern.tbar.ChangeCondition;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

public class AddIf_ThrowException extends ChangeCondition {
    @Override
    public void generatePatches() {
        this.ignoreOtherMethods = true;
        Map<ITree, Integer> allPredicateExps = identifyPredicateExpressions();
        List<String> predicateExps = allPredicateExps.keySet().stream().map(ITree::getLabel)
                .limit(20)
                .toList();

        ContextReader.readAllVariablesAndFields(this.getSuspiciousCodeTree(), allVarNamesMap, varTypesMap, allVarNamesList, this.sourceCodePath, null);
        List<String> varNames = identifyNumberVars();
        List<String> includedVarNames = new ArrayList<>();
        for (String varName : varNames) {
            boolean included = true;
            for (String predicateExp : predicateExps) {
                if (Arrays.asList(predicateExp.split("\\s+")).contains(varName)) {
                    included = false;
                    break;
                }
            }
            if (included) {
                if (varName.startsWith("this.")) {
                    if (!varNames.contains(varName.replace("this.", ""))) {
                        includedVarNames.add(varName);
                    }
                } else {
                    includedVarNames.add(varName);
                }
            }
        }

        includedVarNames = includedVarNames.stream().limit(20).toList();

        Map<String, Integer> exps = collectExceptionTypes();
        if (exps.isEmpty()) exps.put("IllegalArgumentException", 5);

        List<String> ingredients = new ArrayList<>(predicateExps);
        ingredients.addAll(exps.keySet());
        ingredients.addAll(includedVarNames);

        this.generateGenericPatch2(this.getSuspiciousCodeTree(),
                "if (<mask0>) {\n"
                        + "throw new <mask1>(\"Vulnerability prevented\");\n"
                        + "}\n"
                        + this.getSuspiciousCodeStr(), ingredients
        );
    }

    @Override
    public String getName() {
        return "Generic:" + super.getName();
    }

    @Override
    public String getPatternId() {
        return "AddIfAndThrowException";
    }
}
