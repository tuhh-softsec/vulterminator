package de.tuhh.e22.vulterminator.fixpattern.vulterminator;

import de.tuhh.e22.vulterminator.ast.ITree;
import de.tuhh.e22.vulterminator.fixpattern.tbar.AlterMethodInvocation;
import de.tuhh.e22.vulterminator.utils.Checker;

import java.util.ArrayList;
import java.util.List;


public class SecureYamlInitializer extends AlterMethodInvocation {

    private static final String SNAKEYAML_SAFE_CONSTRUCTOR = "new org.yaml.snakeyaml.constructor.SafeConstructor()";

    @Override
    public void generatePatches() {
        List<MethodInvocationExpression> suspMethodInvocations = this.identifySuspiciousMethodInvocations();
        for (MethodInvocationExpression suspMI : suspMethodInvocations) {
            String methodName = suspMI.getMethodName();
            // Prevent the deserialization vulns in SnakeYAML which causes Command Injection vulns
            // Use SafeConstructor() to enable secure construction
            // related to CWE-502, CWE-94
            if ("Yaml".equals(methodName) || "org.yaml.snakeyaml.Yaml".equals(methodName)) {
                ITree methodInvocationNode = suspMI.getCodeAst();

                List<ITree> paraAsts = new ArrayList<>();
                boolean isParameter = false;
                for (ITree paraAst : methodInvocationNode.getChildren()) {
                    if (isParameter) {
                        paraAsts.add(paraAst);
                    } else if (Checker.isSimpleType(paraAst.getType())) {
                        isParameter = true;
                    }
                }

                if (paraAsts.isEmpty()) {
                    int startPos = methodInvocationNode.getPos() + 4;  // an offset of 4 is for "new " keyword
                    int endPos = startPos + methodName.length();
                    String codePart1 = this.getSubSuspiciouCodeStr(suspCodeStartPos, startPos);
                    String codePart2 = this.getSubSuspiciouCodeStr(endPos, suspCodeEndPos);
                    codePart2 = codePart2.charAt(0) + SNAKEYAML_SAFE_CONSTRUCTOR + codePart2.substring(1);

                    String fixedCodeStr = codePart1 + methodName + codePart2;
                    this.generatePatch(fixedCodeStr);
                } else {
                    ITree fstParam = paraAsts.get(0);
                    String fstParamType = varTypesMap.get(fstParam.getLabel());

                    String addedParams = SNAKEYAML_SAFE_CONSTRUCTOR;
                    if ("LoaderOptions".equals(fstParamType) || "org.yaml.snakeyaml.LoaderOptions".equals(fstParamType)) {
                        addedParams += ", new org.yaml.snakeyaml.representer.Representer(), new org.yaml.snakeyaml.DumperOptions()";
                    } else if ("DumperOptions".equals(fstParamType) || "org.yaml.snakeyaml.DumperOptions".equals(fstParamType)) {
                        addedParams += ", new org.yaml.snakeyaml.representer.Representer()";
                    }

                    int paraStartPos = fstParam.getPos();
                    String codePart1 = this.getSubSuspiciouCodeStr(suspCodeStartPos, paraStartPos);
                    String codePart2 = this.getSubSuspiciouCodeStr(paraStartPos, suspCodeEndPos);
                    String fixedCodeStr = codePart1 + addedParams + ", " + codePart2;
                    this.generatePatch(fixedCodeStr);
                }
            }
        }
    }

    @Override
    public String getName() {
        return "Heuristic:" + super.getName();
    }
}

