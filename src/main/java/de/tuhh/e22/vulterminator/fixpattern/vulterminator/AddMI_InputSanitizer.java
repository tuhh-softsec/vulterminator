package de.tuhh.e22.vulterminator.fixpattern.vulterminator;

import de.tuhh.e22.vulterminator.ast.ITree;
import de.tuhh.e22.vulterminator.fixpattern.context.ContextReader;
import de.tuhh.e22.vulterminator.fixpattern.context.ingreds.StringMethodInvocationIngredient;
import de.tuhh.e22.vulterminator.fixpattern.tbar.AlterMethodInvocation;
import de.tuhh.e22.vulterminator.utils.Checker;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;

public class AddMI_InputSanitizer extends AlterMethodInvocation {

    private static final Logger logger = LoggerFactory.getLogger(AddMI_InputSanitizer.class);

    @Override
    public void generatePatches() {
        ITree suspCodeTree = this.getSuspiciousCodeTree();
        ContextReader.readAllVariablesAndFields(suspCodeTree, allVarNamesMap, varTypesMap, allVarNamesList, this.sourceCodePath, null);

        List<ITree> suspVars = new ArrayList<>();
        identifySuspiciousVariables(suspCodeTree, suspVars);
        suspVars = suspVars.stream().filter(v -> allVarNamesMap.containsKey("String") && allVarNamesMap.get("String").contains(v.getLabel())).toList();

        List<ITree> taintedInputs = new ArrayList<>(suspVars);

        List<MethodInvocationExpression> suspMethodInvocations = this.identifySuspiciousMethodInvocations();
        suspMethodInvocations = suspMethodInvocations.stream().filter(mi -> /*"toString".equals(mi.getMethodName()) || */mi.getPossibleParameterTypes() != null && mi.getPossibleParameterTypes().contains("String")).toList();
        suspMethodInvocations.forEach(mi -> taintedInputs.add(mi.getCodeAst()));

        for (ITree taintedInput : taintedInputs) {

            int startPos = taintedInput.getPos();
            int endPos = startPos + taintedInput.getLength();
            String codePart1 = this.getSubSuspiciouCodeStr(suspCodeStartPos, startPos);
            String codePart2 = this.getSubSuspiciouCodeStr(endPos, suspCodeEndPos);

            String fixedCodeStr = codePart1 + String.format("<mask0>(%s)", taintedInput.getLabel()) + codePart2;
            String fixedCodeStr2 = codePart1 + String.format("%s.<mask0>()", taintedInput.getLabel()) + codePart2;

            // collect list of fix ingredient candidates
            ITree classNodeTree = suspCodeTree;
            while (classNodeTree != null) {
                if (Checker.isTypeDeclaration(classNodeTree.getType())) break;
                classNodeTree = classNodeTree.getParent();
            }

            Map<String, StringMethodInvocationIngredient> miIngreds = ContextReader.collectMethodsAsInputSanitizationIngredients(this.sourceCodePath, this.projectPath, "", classNodeTree);
            List<StringMethodInvocationIngredient> sortedMiIngredList = new ArrayList<>(miIngreds.values());
            sortedMiIngredList.sort(Comparator.comparingDouble(StringMethodInvocationIngredient::getScore).reversed());
//            sortedMiIngredList.forEach(mi -> System.out.println(mi.className+"."+mi.methodName + ": " + mi.getScore()));
            List<String> fixIngredients = sortedMiIngredList.stream().map(i -> i.isStatic ? i.className + " " + i.methodName : i.methodName)
                    .limit(20)
                    .toList();

            this.generateGenericPatch(taintedInput, fixedCodeStr, fixIngredients);
//            this.generateGenericPatch(taintedInput, fixedCodeStr2, List.of("trim", "replace", "replaceAll"));

            // try commonly used lib for input sanitization
//            this.generatePatch(codePart1 + String.format("org.apache.commons.lang3.StringEscapeUtils.escapeHtml(%s)", taintedInput.getLabel()) + codePart2);
        }
    }

    private void identifySuspiciousVariables(ITree suspCodeAst, List<ITree> allSuspVariables) {
        List<ITree> children = suspCodeAst.getChildren();
        for (ITree child : children) {
            int childType = child.getType();
            if (Checker.isSimpleName(childType)) {
                int parentType = suspCodeAst.getType();
                if ((Checker.isAssignment(parentType) || Checker.isVariableDeclarationFragment(parentType))
                        && suspCodeAst.getChildPosition(child) == 0) {
                    continue;
                }
                if ((Checker.isQualifiedName(parentType) || Checker.isFieldAccess(parentType) || Checker.isSuperFieldAccess(parentType)) &&
                        suspCodeAst.getChildPosition(child) == children.size() - 1) {
                    continue;
                }

                String varName = ContextReader.readVariableName(child);
                if (varName != null && !varName.endsWith(".length")) {
                    if (!allSuspVariables.contains(child)) allSuspVariables.add(child);
                } else identifySuspiciousVariables(child, allSuspVariables);
            } else if (Checker.isFieldAccess(childType) || Checker.isSuperFieldAccess(childType)) {
                int parentType = suspCodeAst.getType();
                if ((Checker.isAssignment(parentType) || Checker.isVariableDeclarationFragment(parentType))
                        && suspCodeAst.getChildPosition(child) == 0) {
                    continue;
                }
                String nameStr = child.getLabel(); // "this."/"super." + varName
                if (!allSuspVariables.contains(child)) allSuspVariables.add(child);
            } else identifySuspiciousVariables(child, allSuspVariables);
        }
    }

    @Override
    public String getName() {
        return "Generic:" + super.getName();
    }

    @Override
    public String getPatternId() {
        return "SanitizeInput";
    }
}
