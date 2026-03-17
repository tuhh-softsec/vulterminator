package de.tuhh.e22.vulterminator.utils;

import org.apache.commons.io.FileUtils;
import org.apache.commons.io.IOUtils;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.*;

public class TestUtils {

    public static List<String> runTestCmd(String testCmd, String buggyProjectPath, String bugId, String jvmHome) throws InterruptedException, IOException {
        ShellUtils.exec(Collections.singletonList("python3 read_test_results.py clean " + buggyProjectPath), bugId, buggyProjectPath);

        String results = ShellUtils.exec(Collections.singletonList(
                "export JAVA_HOME=" + jvmHome + ";" + testCmd), bugId, buggyProjectPath);

        if (results.contains("VM crash or System.exit called")) {
            throw new InterruptedException("VM has crashed while running tests");
        }
        if (results.contains("Compilation failure") || results.contains("Compilation failed")) {
            throw new InterruptedException("Compilation failure");
        }
        if (results.contains("No tests were executed!")) {
            throw new InterruptedException("No tests were executed!");
        }
        if (results.contains("BUILD FAILURE")) {
            throw new InterruptedException("BUILD FAILURE");
        }
        results = ShellUtils.exec(Collections.singletonList("python3 read_test_results.py " + buggyProjectPath), bugId, buggyProjectPath);
        return readTestResultsFromScripts(results);
    }

    public static void saveTestReaderScript(String execDir) {
        String fileName = "read_test_results.py";
        InputStream is = ShellUtils.class.getResourceAsStream("/python/" + fileName);
        //Read File Content
        String content = null;
        try {
            content = IOUtils.toString(is, StandardCharsets.UTF_8);
            FileUtils.write(new File(execDir + File.separator + fileName), content, StandardCharsets.UTF_8);
        } catch (IOException e) {
            e.printStackTrace();
        }
    }

    private static List<String> readTestResultsFromScripts(String results) {
        Set<String> failingTests = new HashSet<>();
        String[] testResults = results.split("\n");
        for (String testResult : testResults) {
            if (testResult.isEmpty()) continue;
            failingTests.add(testResult.trim());
        }
        return new ArrayList<>(failingTests);
    }

    public static String readPatch(String projectName) {
        try {
            String buggyProject = projectName.substring(projectName.lastIndexOf("/") + 1);
            return ShellUtils.exec(Arrays.asList("cd " + projectName + "\n", "git diff"), buggyProject).trim();
        } catch (IOException e) {
            return null;
        }
    }

    public static String diff(File oldFile, File newFile, String buggyProject) {
        try {
            return ShellUtils.exec(
                    Collections.singletonList("diff " + newFile.getAbsolutePath() + " " + oldFile.getAbsolutePath()),
                    buggyProject).trim();
        } catch (IOException e) {
            return null;
        }
    }

}
