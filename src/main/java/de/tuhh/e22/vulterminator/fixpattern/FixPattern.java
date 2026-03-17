package de.tuhh.e22.vulterminator.fixpattern;

import de.tuhh.e22.vulterminator.ast.ITree;
import de.tuhh.e22.vulterminator.ast.JavaCodeFileParser;
import de.tuhh.e22.vulterminator.fixpattern.context.ContextReader;
import de.tuhh.e22.vulterminator.fixpattern.context.Dictionary;
import de.tuhh.e22.vulterminator.fixpattern.context.Field;
import de.tuhh.e22.vulterminator.fixpattern.context.Method;
import de.tuhh.e22.vulterminator.fixpattern.tbar.*;
import de.tuhh.e22.vulterminator.fixpattern.vulterminator.*;
import de.tuhh.e22.vulterminator.patch.Patch;
import de.tuhh.e22.vulterminator.utils.Checker;
import de.tuhh.e22.vulterminator.utils.DataStore;
import de.tuhh.e22.vulterminator.utils.FileHelper;
import de.tuhh.e22.vulterminator.utils.ShellUtils;
import org.apache.commons.io.FileUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

public abstract class FixPattern implements IFixPattern {

    private static Logger log = LoggerFactory.getLogger(FixPattern.class);

    protected String sourceCodePath;
    protected String projectPath;

    protected String libs;
    private File sourceCodeFile;
    private String sourceCodeString;
    protected String suspJavaFileCode;
    protected Dictionary dic;

    private String suspiciousCodeStr;
    private ITree suspiciousCodeTree;
    protected int suspCodeStartPos, suspCodeEndPos;
    protected List<Patch> patchesList = new ArrayList<>();

    protected Map<String, String> varTypesMap = new HashMap<>();
    protected List<String> allVarNamesList = new ArrayList<>();
    protected Map<String, List<String>> allVarNamesMap = new HashMap<>();
    protected boolean suggestionMode = false;
    protected String cweID;

    public void setSuggestionMode(boolean suggestionMode) {
        this.suggestionMode = suggestionMode;
    }

    public String getPatternId() {
        return "Other";
    }

    protected void generatePatch(String fixedCodeStr1) {
//		log.debug("Patch Candidate: " + fixedCodeStr1);
        // replace buggyCodeStr with fixedCodeStr1;
        Patch patch = new Patch();
        patch.setFixedCodeStr1(fixedCodeStr1);
        this.patchesList.add(patch);
    }

    protected void generateGenericPatch(ITree suspTree, String fixedCodeStr, List<String> fixIngredients) {
        ITree parent = suspTree;
        while (parent != null && !Checker.isMethodDeclaration(parent.getType())) {
            parent = parent.getParent();
        }
        if (parent == null) return;

        int parentStartPos = parent.getPos();
        int parentEndPos = parent.getPos() + parent.getLength();

        this.sourceCodeString = FileHelper.readFile(this.sourceCodeFile);
        String suspMethod = this.sourceCodeString.substring(parentStartPos, parentEndPos);
        String methodPart1 = suspMethod.substring(parent.getChild(0).getPos() - parentStartPos, this.suspCodeStartPos - parentStartPos);
        String methodPart2 = suspMethod.substring(this.suspCodeEndPos - parentStartPos);
        suspMethod = methodPart1 + fixedCodeStr + methodPart2;

        try {
            // remove all leading spaces
            List<String> lines = List.of(suspMethod.split("\n"));
            lines = lines.stream().map(String::strip).filter(f -> !f.isBlank()).toList();
            suspMethod = String.join("\n", lines);
            String metadata = String.format("/*FIX_PATTERN: %s*/\n", this.getPatternId());
            if (!fixIngredients.isEmpty())
                metadata += String.format("/*FIX_INGRES: %s*/\n", String.join(" ", fixIngredients));
            suspMethod = metadata + suspMethod;

            String inputFile = DataStore.TEMP_FILES_PATH + "singlemask_input.txt";
            FileHelper.outputToFile(inputFile, suspMethod, false);
            String predictedCodeStr = ShellUtils.execUniXCoderSingleMaskRepair(inputFile);

            List<String> predictedCodes = Stream.of(predictedCodeStr.split("\n")).map(String::strip).toList();
            if (predictedCodes.isEmpty()) return;

            int beamSize = 100;
            for (int i = 0; i < Math.min(beamSize, predictedCodes.size()); i++) {
                Patch patch = new Patch();
                patch.setGenericPattern(true);

                String predictedCode = predictedCodes.get(i);
                String fixedCodeStr1 = fixedCodeStr.replace("<mask0>", predictedCode);
                if (fixedCodeStr1.contains("<mask")) continue;

                patch.setFixedCodeStr1(fixedCodeStr1);
                this.patchesList.add(patch);
            }
        } catch (Exception e) {
            log.debug("Error while parsing results from UniXCoder: " + e.getMessage());
        }
    }

    protected void generateGenericPatch2(ITree suspTree, String fixedCodeStr, List<String> fixIngredients) {
        ITree parent = suspTree;
        while (parent != null && !Checker.isMethodDeclaration(parent.getType())) {
            parent = parent.getParent();
        }
        if (parent == null) return;

        int parentStartPos = parent.getPos();
        int parentEndPos = parent.getPos() + parent.getLength();

        try {
            this.sourceCodeString = FileHelper.readFile(this.sourceCodeFile);
            String suspMethod = this.sourceCodeString.substring(parentStartPos, parentEndPos);
            String methodPart1 = suspMethod.substring(parent.getChild(0).getPos() - parentStartPos, this.suspCodeStartPos - parentStartPos);
            String methodPart2 = suspMethod.substring(this.suspCodeEndPos - parentStartPos);
            suspMethod = methodPart1 + fixedCodeStr + methodPart2;

            // remove all leading spaces
            List<String> lines = List.of(suspMethod.split("\n"));
            lines = lines.stream().map(String::strip).filter(f -> !f.isBlank()).toList();
            suspMethod = String.join("\n", lines);

            String metadata = String.format("/*FIX_PATTERN: %s*/\n", this.getPatternId());
            if (!fixIngredients.isEmpty())
                metadata += String.format("/*FIX_INGRES: %s*/\n", String.join(" ", fixIngredients));
            suspMethod = metadata + suspMethod;

            String inputFile = DataStore.TEMP_FILES_PATH + "multiplemask_input.txt";
            FileHelper.outputToFile(inputFile, suspMethod, false);
            String predictedCodeStr = ShellUtils.execUniXCoderMultipleMaskRepair(inputFile);

            List<String[]> predictedCodes = Stream.of(predictedCodeStr.split("\n"))
                    .filter(x -> x.contains("|VULTER|"))
                    .map(String::strip).map(x -> x.split("\\|VULTER\\|")).toList();
            if (predictedCodes.isEmpty()) return;

            int beamSize = 100;
            for (int i = 0; i < Math.min(beamSize, predictedCodes.size()); i++) {
                String[] predictedCode = predictedCodes.get(i);
                if (predictedCode.length != 2) continue;

                Patch patch = new Patch();
                patch.setGenericPattern(true);

                String fixedCodeStr1 = fixedCodeStr.replace("<mask0>", predictedCode[0]);
                fixedCodeStr1 = fixedCodeStr1.replace("<mask1>", predictedCode[1]);
                if (fixedCodeStr1.contains("<mask")) continue;

                patch.setFixedCodeStr1(fixedCodeStr1);
                this.patchesList.add(patch);
            }
        } catch (Exception e) {
            log.debug("Error while parsing results from UniXCoder: " + e.getMessage());
        }
    }

    protected void generatePatch(int suspCodeEndPos, String fixedCodeStr1) {
        Patch patch = new Patch();
        patch.setBuggyCodeEndPos(suspCodeEndPos);
        patch.setFixedCodeStr1(fixedCodeStr1);
        this.patchesList.add(patch);
    }

    protected void generatePatch(int suspCodeStartPos, int suspCodeEndPos, String fixedCodeStr1, String fixedCodeStr2) {
        Patch patch = new Patch();
        patch.setBuggyCodeStartPos(suspCodeStartPos);
        patch.setBuggyCodeEndPos(suspCodeEndPos);
        patch.setFixedCodeStr1(fixedCodeStr1);
        patch.setFixedCodeStr2(fixedCodeStr2);
        this.patchesList.add(patch);
    }

    public void setSourceCodePath(String sourceCodePath) {
        this.sourceCodePath = sourceCodePath;
    }

    public void setLibs(String libs) {
        this.libs = libs;
    }

    public String getLibs() {
        return libs;
    }

    public void setSourceCodePath(String sourceCodePath, File sourceCodeFile) {
        this.sourceCodePath = sourceCodePath;
        this.sourceCodeFile = sourceCodeFile;
        try {
            this.suspJavaFileCode = FileUtils.readFileToString(sourceCodeFile, "UTF-8");
        } catch (IOException e) {
            this.suspJavaFileCode = "";
        }
    }

    @Override
    public String getSuspiciousCodeStr() {
        return suspiciousCodeStr;
    }

    @Override
    public void setSuspiciousCodeStr(String suspiciousCodeStr) {
        this.suspiciousCodeStr = suspiciousCodeStr;
    }

    @Override
    public ITree getSuspiciousCodeTree() {
        return suspiciousCodeTree;
    }

    @Override
    public void setSuspiciousCodeTree(ITree suspiciousCodeTree) {
        this.suspiciousCodeTree = suspiciousCodeTree;
        suspCodeStartPos = suspiciousCodeTree.getPos();
        suspCodeEndPos = suspCodeStartPos + suspiciousCodeTree.getLength();
    }

    @Override
    public List<Patch> getPatches() {
        return patchesList;
    }

    @Override
    public String getSubSuspiciouCodeStr(int startPos, int endPos) {
        int beginIndex = startPos - suspCodeStartPos;
        int endIndex = endPos - suspCodeStartPos;
        return this.suspiciousCodeStr.substring(beginIndex, endIndex);
    }

    @Override
    public void setDictionary(Dictionary dictionary) {
        ITree classNodeTree = this.suspiciousCodeTree;
        while (true) {
            if (Checker.isTypeDeclaration(classNodeTree.getType())) break;
            classNodeTree = classNodeTree.getParent();
            if (classNodeTree == null) return;
        }
        String classPath = ContextReader.readClassNameAndPath(classNodeTree);
        this.dic = new Dictionary();
        if (dictionary == null) {
            String sourceCodeFileName = sourceCodeFile.getName();
            sourceCodeFileName = "." + sourceCodeFileName.substring(0, sourceCodeFileName.length() - 5);
            if (!classPath.endsWith(sourceCodeFileName)) {
                classPath = classPath.substring(0, classPath.lastIndexOf(sourceCodeFileName + ".")) + sourceCodeFileName;
            }
            File javaCodeFile = new File(this.sourceCodePath, classPath.replace(".", "/") + ".java");
            JavaCodeFileParser jcfp = new JavaCodeFileParser(javaCodeFile);
            dic.setAllFields(jcfp.fields);
            dic.setImportedDependencies(jcfp.importMaps);
            dic.setMethods(jcfp.methods);
            dic.setSuperClasses(jcfp.superClassNames);

//			List<String> importedClasses = jcfp.importDeclarations;
//			for (String importedClass : importedClasses) {
//				File javaFile = new File(this.sourceCodePath + importedClass.replace(".", "/") + ".java");
//				if (!javaFile.exists()) continue;
//				jcfp = new JavaCodeFileParser(javaFile);
//				dic.setAllFields(jcfp.fields);
//				dic.setImportedDependencies(jcfp.importMaps);
//				dic.setMethods(jcfp.methods);
//				dic.setSuperClasses(jcfp.superClassNames);
//			}
        } else {
            String superClass = dictionary.findSuperClassName(classPath);
            List<String> importedDependencies = dictionary.findImportedDependencies(classPath);
            addToDictionary(dictionary, classPath);

            while (superClass != null) {
                addToDictionary(dictionary, superClass);
                String superClass_ = dictionary.findSuperClassName(superClass);
                superClass = superClass_;
            }

            if (importedDependencies != null) {
                for (String importedDependency : importedDependencies) {
                    addToDictionary(dictionary, importedDependency);
                }
            }
        }
    }

    private void addToDictionary(Dictionary dictionary, String classPath) {
        String superClass = dictionary.findSuperClassName(classPath);
        List<String> importedDependencies = dictionary.findImportedDependencies(classPath);
        List<Field> fields = dictionary.findFieldsByClassPath(classPath);
        List<Method> methods = dictionary.getMethods().get(classPath);

        dic.getAllFields().put(classPath, fields);
        dic.getMethods().put(classPath, methods);
        if (superClass != null) dic.getSuperClasses().put(classPath, superClass);
        dic.getImportedDependencies().put(classPath, importedDependencies);
    }

    protected void clear() {
        allVarNamesMap.clear();
        varTypesMap.clear();
        allVarNamesList.clear();
        if (dic != null) dic.clear();
    }

    public String getName() {
        return this.getClass().getSimpleName();
    }

    /**
     * Very important!!! Update this method when a new FixPattern is created
     *
     * @param other
     * @return
     */
    public static FixPattern clone(FixPattern other) {

        if (other instanceof SecureRandomInitializer) return new SecureRandomInitializer();
        if (other instanceof SecureYamlInitializer) return new SecureYamlInitializer();
        if (other instanceof XXEPreventer) return new XXEPreventer();
        if (other instanceof SensitiveInfoRemover) return new SensitiveInfoRemover();
        if (other instanceof PathTraversalPreventer) return new PathTraversalPreventer();
        if (other instanceof SecureTempFileEnforcer) return new SecureTempFileEnforcer();

        if (other instanceof AddMI_InputSanitizer) return new AddMI_InputSanitizer();
        if (other instanceof AddMI_Permission) return new AddMI_Permission();
        if (other instanceof AddIf_ThrowException) return new AddIf_ThrowException();
        if (other instanceof BreakInfiniteLoop) return new BreakInfiniteLoop();
        if (other instanceof AddIf_Return) return new AddIf_Return();

        if (other instanceof MethodInvocationMutator) return new MethodInvocationMutator();
        if (other instanceof ConditionalExpressionMutator)
            return new ConditionalExpressionMutator(((ConditionalExpressionMutator) other).getType());
        if (other instanceof ClassCastChecker) return new ClassCastChecker();
        if (other instanceof CNIdiomNoSuperCall) return new CNIdiomNoSuperCall();
        if (other instanceof DataTypeReplacer) return new DataTypeReplacer();
        if (other instanceof ICASTIdivCastToDouble) return new ICASTIdivCastToDouble();
        if (other instanceof LiteralExpressionMutator) return new LiteralExpressionMutator();
        if (other instanceof NPEqualsShouldHandleNullArgument) return new NPEqualsShouldHandleNullArgument();
        if (other instanceof NullPointerChecker) return new NullPointerChecker();
        if (other instanceof OperatorMutator) return new OperatorMutator(((OperatorMutator) other).getOperatorType());
        if (other instanceof RangeChecker) return new RangeChecker(((RangeChecker) other).isArrayAccess());
        if (other instanceof ReturnStatementMutator)
            return new ReturnStatementMutator(((ReturnStatementMutator) other).getReturnType());
        if (other instanceof StatementInserter) return new StatementInserter();
        if (other instanceof StatementMover) return new StatementMover();
        if (other instanceof StatementRemover) return new StatementRemover();
        if (other instanceof VariableReplacer) return new VariableReplacer();
        return null;
    }

    public void setCweID(String cweID) {
        this.cweID = cweID;
    }

    public void setProjectPath(String projectPath) {
        this.projectPath = projectPath;
    }
}
