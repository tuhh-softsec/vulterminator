package de.tuhh.e22.vulterminator.engine;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import de.tuhh.e22.vulterminator.ast.ITree;
import de.tuhh.e22.vulterminator.fixpattern.FixPattern;
import de.tuhh.e22.vulterminator.fl.SuspiciousCodeParser;
import de.tuhh.e22.vulterminator.fl.SuspiciousNode;
import de.tuhh.e22.vulterminator.fl.SuspiciousPosition;
import de.tuhh.e22.vulterminator.patch.Patch;
import de.tuhh.e22.vulterminator.utils.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.util.*;

public abstract class RepairEngine {

    private static final Logger logger = LoggerFactory.getLogger(RepairEngine.class);

    protected DataStore ds;
    protected int patchId = 0;

    public RepairEngine(DataStore ds) {
        this.ds = ds;

        TestUtils.saveTestReaderScript(ds.projectPath);
    }

    public abstract void repair();

    protected void outputPatch(String patchCandidateStr, SuspiciousNode... scns) {
        StringBuilder data = new StringBuilder("//**********************************************************\n");

        for (SuspiciousNode scn : scns) {
            data.append(scn.suspiciousJavaFile).append(" ------ ").append(scn.buggyLine).append("\n");
        }
        data.deleteCharAt(data.length() - 1);
        data.append("\n//**********************************************************\n")
                .append("===Patch Diff===\n")
                .append(patchCandidateStr);

        FileHelper.outputToFile(
                ds.outputPath + "/fixed_bugs/" + ds.bugId + "/Patch_" + patchId + ".txt",
                data.toString(),
                false);
    }

    public Set<String> parseFailingTests() {
        Set<String> positiveTestMethods;
        Set<String> negativeTestMethods;

        positiveTestMethods = new HashSet<String>();
        negativeTestMethods = new HashSet<String>();
        File testFile = new File(ds.bugDataPath, "tests.json");
        Gson gson = new Gson();
        JsonObject jsonObj = gson.fromJson(FileHelper.readFile(testFile), JsonObject.class);
        JsonObject testsObj = jsonObj.getAsJsonObject("tests");
        JsonArray passingTests = testsObj.getAsJsonArray("passing_tests");
        JsonArray failures = testsObj.getAsJsonArray("failures");

        for (JsonElement item : passingTests) {
            String passingTest = item.getAsString();
            positiveTestMethods.add(passingTest);
        }

        for (JsonElement item : failures) {
            JsonObject failure = item.getAsJsonObject();
            String testClass = failure.get("test_class").getAsString();
            String testMethod = failure.get("test_method").getAsString();
            String failingTest = testClass + "#" + testMethod;
            negativeTestMethods.add(failingTest);
        }
        return negativeTestMethods;
    }

    public List<SuspiciousPosition> faultLocalization() {
        List<SuspiciousPosition> suspiciousCodeList = new ArrayList<>();

        File flFile = new File(ds.bugDataPath, "spectra.txt");
        if (flFile.exists()) { // Use predefined FL positions
            String[] flInfo = FileHelper.readFile(flFile).split("\n");

            for (String info : flInfo) {
                SuspiciousPosition sp = new SuspiciousPosition();
                sp.classPath = info.split("#")[0].replace("$", ".");
                sp.lineNumber = Integer.parseInt(info.split(":")[1].split(",")[0]);
                suspiciousCodeList.add(sp);
            }
        } else {
            logger.error("Please provide the Fault Localization file!");
            System.exit(1);
        }

        return suspiciousCodeList;
    }

    public List<SuspiciousNode> parseSuspiciousCode(SuspiciousPosition suspiciousCode) {
        String suspiciousClassName = suspiciousCode.classPath;
        int buggyLine = suspiciousCode.lineNumber;

        if (suspiciousClassName.contains("$")) {
            suspiciousClassName = suspiciousClassName.substring(0, suspiciousClassName.indexOf("$"));
        }
        String suspiciousJavaFile = suspiciousClassName.replace(".", "/") + ".java";

        suspiciousClassName = suspiciousJavaFile.substring(0, suspiciousJavaFile.length() - 5).replace("/", ".");

        String filePath = new File(ds.getAbsSrcPath(), suspiciousJavaFile).getAbsolutePath();
        File suspCodeFile = new File(filePath);
        if (!suspCodeFile.exists()) return null;
        SuspiciousCodeParser scp = new SuspiciousCodeParser();
        scp.parseSuspiciousCode(new File(filePath), buggyLine);

        List<Pair<ITree, String>> suspiciousCodePairs = scp.getSuspiciousCode();
        if (suspiciousCodePairs.isEmpty()) {
            logger.debug("Failed to identify the buggy statement in: " + suspiciousClassName + " --- " + buggyLine);
            return null;
        }

        File targetJavaFile = new File(FileUtils.getFileAddressOfJava(ds.getAbsSrcPath(), suspiciousClassName));
        File targetClassFile = new File(FileUtils.getFileAddressOfClass(ds.getAbsClassPath(), suspiciousClassName));
        File javaBackup = new File(FileUtils.tempJavaPath(suspiciousClassName, ds.bugId));
        File classBackup = new File(FileUtils.tempClassPath(suspiciousClassName, ds.bugId));

        List<SuspiciousNode> scns = new ArrayList<>();
        for (Pair<ITree, String> suspCodePair : suspiciousCodePairs) {
            ITree suspCodeAstNode = suspCodePair.getFirst(); //scp.getSuspiciousCodeAstNode();
            String suspCodeStr = suspCodePair.getSecond(); //scp.getSuspiciousCodeStr();

            int startPos = suspCodeAstNode.getPos();
            int endPos = startPos + suspCodeAstNode.getLength();
            SuspiciousNode scn = new SuspiciousNode(javaBackup, classBackup, targetJavaFile, targetClassFile,
                    startPos, endPos, suspCodeAstNode, suspCodeStr, suspiciousJavaFile, buggyLine);
            scns.add(scn);
        }
        return scns;
    }

    protected abstract List<FixPattern> selectFixPatterns(SuspiciousNode suspNode, List<Integer> distinctContextInfo);

    protected List<Patch> generatePatches(FixPattern fp, SuspiciousNode scn) {
        fp.setSuspiciousCodeStr(scn.suspCodeStr);
        fp.setSuspiciousCodeTree(scn.suspCodeAstNode);
        if (scn.javaBackup == null) {
            fp.setSourceCodePath(ds.getAbsSrcPath());
            fp.setProjectPath(ds.projectPath);
        } else {
            fp.setSourceCodePath(ds.getAbsSrcPath(), scn.javaBackup);
            fp.setProjectPath(ds.projectPath);
        }

        fp.setLibs(ds.extraClasspath);
        fp.setDictionary(null);
        fp.generatePatches();

        List<Patch> patches = fp.getPatches();
        for (Patch p : patches) {
            p.setFixPattern(fp.getName());
        }

        return patches;
    }

    protected void applyPatchGroup(List<Patch> patchGroup, List<SuspiciousNode> scnGroup) {
        boolean append = false;
        for (int i = patchGroup.size() - 1; i >= 0; i--) {
            // should apply from the last scn (the lowest position of the file) to maintain the line info of other scns
            applyPatch(scnGroup.get(i), patchGroup.get(i), append);
            append = true;
        }
    }

    protected void applyPatch(SuspiciousNode scn, Patch patch, boolean append) {
        String javaCode = append ? FileHelper.readFile(scn.targetJavaFile) : FileHelper.readFile(scn.javaBackup);

        String fixedCodeStr1 = patch.getFixedCodeStr1();
        String fixedCodeStr2 = patch.getFixedCodeStr2();
        int exactBuggyCodeStartPos = patch.getBuggyCodeStartPos();
        int exactBuggyCodeEndPos = patch.getBuggyCodeEndPos();
        String patchCode = fixedCodeStr1;
        boolean needBuggyCode = false;

        if (exactBuggyCodeEndPos > exactBuggyCodeStartPos) {
            if ("MOVE-BUGGY-STATEMENT".equals(fixedCodeStr2)) {
                // move statement position.
            } else if (exactBuggyCodeStartPos != -1 && exactBuggyCodeStartPos < scn.startPos) {
                // Remove the buggy method declaration.
            } else {
                needBuggyCode = true;
                if (exactBuggyCodeStartPos == 0) {
                    // Insert the missing override method, the buggy node is TypeDeclaration.
                    int pos = scn.suspCodeAstNode.getPos() + scn.suspCodeAstNode.getLength() - 1;
                    for (int i = pos; i >= 0; i--) {
                        if (javaCode.charAt(i) == '}') {
                            exactBuggyCodeStartPos = i;
                            exactBuggyCodeEndPos = i + 1;
                            break;
                        }
                    }
                } else if (exactBuggyCodeStartPos == -1) {
                    // Insert generated patch code before the buggy code.
                    exactBuggyCodeStartPos = scn.startPos;
                    exactBuggyCodeEndPos = scn.endPos;
                } else {
                    // Insert a block-held statement to surround the buggy code
                }
            }
        } else if (exactBuggyCodeStartPos == -1 && exactBuggyCodeEndPos == -1) {
            // Replace the buggy code with the generated patch code.
            exactBuggyCodeStartPos = scn.startPos;
            exactBuggyCodeEndPos = scn.endPos;
        } else if (exactBuggyCodeStartPos == exactBuggyCodeEndPos) {
            // Remove buggy variable declaration statement.
            exactBuggyCodeStartPos = scn.startPos;
        }

        patch.setBuggyCodeStartPos(exactBuggyCodeStartPos);
        patch.setBuggyCodeEndPos(exactBuggyCodeEndPos);
        String buggyCode;
        try {
            buggyCode = javaCode.substring(exactBuggyCodeStartPos, exactBuggyCodeEndPos);
            if (needBuggyCode) {
                patchCode += buggyCode;
                if (fixedCodeStr2 != null) {
                    patchCode += fixedCodeStr2;
                }
            }

            File newFile = new File(scn.targetJavaFile.getAbsolutePath() + ".temp");
            String patchedJavaFile = javaCode.substring(0, exactBuggyCodeStartPos) + patchCode + javaCode.substring(exactBuggyCodeEndPos);

            if (patch.getCoChangeFixedCodeStr() != null) {
                patchedJavaFile = patchedJavaFile.substring(0, patch.getCoChangeStartPos()) + patch.getCoChangeFixedCodeStr()
                        + patchedJavaFile.substring(patch.getCoChangeEndPos());
            }

            FileHelper.outputToFile(newFile, patchedJavaFile, false);
            newFile.renameTo(scn.targetJavaFile);
        } catch (StringIndexOutOfBoundsException e) {
            logger.debug(exactBuggyCodeStartPos + " ==> " + exactBuggyCodeEndPos + " : " + javaCode.length());
            e.printStackTrace();
            buggyCode = "===StringIndexOutOfBoundsException===";
        }

        patch.setBuggyCodeStr(buggyCode);
        patch.setFixedCodeStr1(patchCode);
    }


    protected boolean validatePatch(SuspiciousNode scn) {
        logger.debug("Compiling...");
        boolean compiled = compile(scn.targetJavaFile.getAbsolutePath(), scn.targetClassFile);
        if (!compiled) {
            return false;
        }

        logger.debug("Running PoV tests...");
        List<String> failedPoVs = test(ds.cmdTestFailing);
        if (!failedPoVs.isEmpty()) {
            return false;
        }

        logger.debug("Running the whole test suite...");
        List<String> failedRegression = test(ds.cmdTestAll);
        if (!failedRegression.isEmpty()) {
            return false;
        }
        return true;
    }

    protected boolean compile(String sourceFilePath, File classFile) {
        try {
            String result = ShellUtils.exec(Collections.singletonList(
                    ds.jvmHome + "/bin/" + "javac -Xlint:unchecked -cp "
                            + ds.getAbsClassPath() + ":" + ds.getAbsTestClassPath() + ":" + ds.extraClasspath
                            + " -d " + ds.getAbsClassPath() + " " + sourceFilePath), ds.bugId);

            if (!classFile.exists()) {
                logger.debug("Failed to compile with: {}", classFile.getAbsolutePath());
                return false;
            }

            logger.debug("Compile Succeed!");
            return true;
        } catch (IOException e) {
            e.printStackTrace();
            logger.debug("Failed to compile due to javac exception!");
            return false;
        }
    }

    protected List<String> test(String testCmd) {
        List<String> failedTests = new ArrayList<>();
        try {
            failedTests.addAll(TestUtils.runTestCmd(testCmd, ds.projectPath, ds.bugId, ds.jvmHome));
            if (failedTests.size() > 0) {
                logger.debug("Failed tests: " + String.join(" '", failedTests));
            }

        } catch (IOException | InterruptedException e) {
            e.printStackTrace();
            logger.debug("Failed to run regression tests!");
            failedTests.add("fake.failed.test.due.to.Error");
        }
        return failedTests;
    }

    protected void backup(File targetJavaFile, File javaBackup) {
        try {
            if (javaBackup.exists()) javaBackup.delete();
            Files.copy(targetJavaFile.toPath(), javaBackup.toPath());
        } catch (IOException e) {
            e.printStackTrace();
        }
    }

    protected void restore(File targetJavaFile, File javaBackup) {
        try {
            targetJavaFile.delete();
            Files.copy(javaBackup.toPath(), targetJavaFile.toPath());
        } catch (IOException e1) {
            e1.printStackTrace();
        }
    }

    protected void backup(File targetJavaFile, File targetClassFile, File javaBackup, File classBackup) {
        try {
            if (!targetClassFile.exists())
                throw new IOException("Not found file: " + targetClassFile.getAbsolutePath());
            if (javaBackup.exists()) javaBackup.delete();
            if (classBackup.exists()) classBackup.delete();
            Files.copy(targetJavaFile.toPath(), javaBackup.toPath());
            Files.copy(targetClassFile.toPath(), classBackup.toPath());
        } catch (IOException e) {
            e.printStackTrace();
        }
    }

    protected void restore(File targetJavaFile, File targetClassFile, File javaBackup, File classBackup) {
        try {
            targetJavaFile.delete();
            targetClassFile.delete();
            Files.copy(javaBackup.toPath(), targetJavaFile.toPath());
            Files.copy(classBackup.toPath(), targetClassFile.toPath());
        } catch (IOException e1) {
            e1.printStackTrace();
        }
    }

    protected void clean() {
        FileHelper.deleteDirectory(DataStore.TEMP_FILES_PATH + "/" + this.ds.bugId);
    }


    protected List<Integer> readAllNodeTypes(ITree suspCodeAstNode) {
        List<Integer> nodeTypes = new ArrayList<>();
        nodeTypes.add(suspCodeAstNode.getType());
        List<ITree> children = suspCodeAstNode.getChildren();
        for (ITree child : children) {
            int childType = child.getType();
            if (Checker.isFieldDeclaration(childType) ||
                    Checker.isMethodDeclaration(childType) ||
                    Checker.isTypeDeclaration(childType) ||
                    Checker.isStatement(childType)) break;
            nodeTypes.addAll(readAllNodeTypes(child));
        }
        return nodeTypes;
    }
}
