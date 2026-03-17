package de.tuhh.e22.vulterminator;

import com.google.gson.Gson;
import com.google.gson.JsonObject;
import de.tuhh.e22.vulterminator.engine.RepairEngine;
import de.tuhh.e22.vulterminator.engine.VulTerminatorRepairEngine;
import de.tuhh.e22.vulterminator.utils.DataStore;
import de.tuhh.e22.vulterminator.utils.FileHelper;
import de.tuhh.e22.vulterminator.utils.ShellUtils;
import net.sourceforge.argparse4j.ArgumentParsers;
import net.sourceforge.argparse4j.inf.ArgumentParser;
import net.sourceforge.argparse4j.inf.ArgumentParserException;
import net.sourceforge.argparse4j.inf.Namespace;
import org.eclipse.core.runtime.Path;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.List;

public class Main {

    private static final Logger logger = LoggerFactory.getLogger(Main.class);

    public static void repairMultipleVulnerabilities() throws IOException {
        List<String> vuls = List.of("VUL4J-6");

        for (int id = 0; id < vuls.size(); id++) {
            String vulId = vuls.get(id);

            String[] args = new String[]{
                    "--vul-id", vulId,
                    "--new", "true",
                    "--suggestion-mode", "false"
            };
            logger.debug("\n\n================================");

            try {
                DataStore ds = parseArgs(args);
                RepairEngine engine = new VulTerminatorRepairEngine(ds);
                engine.repair();
            } catch (Exception ex) {
                logger.error("Error while repairing {}", vulId, ex);
            }

            String workDir = DataStore.VUL4J_WORKDIR + Path.SEPARATOR + vulId;
            if (Files.exists(Paths.get(workDir))) {
                ShellUtils.execVul4JCmd("rm -rf " + workDir);
            }
        }
    }

    public static void main(String[] args) throws IOException {
//        repairMultipleVulnerabilities();

        DataStore ds = parseArgs(args);
        RepairEngine engine = new VulTerminatorRepairEngine(ds);
        engine.repair();

        String workDir = DataStore.VUL4J_WORKDIR + Path.SEPARATOR + ds.bugId;
        if (Files.exists(Paths.get(workDir))) {
            ShellUtils.execVul4JCmd("rm -rf " + workDir);
        }
    }

    private static DataStore parseArgs(String[] args) {
        ArgumentParser parser = ArgumentParsers.newFor("VulTerminator").build()
                .defaultHelp(true)
                .description("Template-based repair for Java vulnerabilities.");

        parser.addArgument("-i", "--vul-id").required(true)
                .help("The Vul4J ID of the vulnerability to be repaired.");
        parser.addArgument("-n", "--new").type(Boolean.class).setDefault(true)
                .help("Vul4J should generate a new vulnerable project.");
        parser.addArgument("-s", "--suggestion-mode").type(Boolean.class).setDefault(false)
                .help("Run in suggestion mode only without patch validation.");

        Namespace ns;
        DataStore ds = new DataStore();

        try {
            ns = parser.parseArgs(args);

            String vulId = ns.getString("vul_id");
            boolean newProject = ns.getBoolean("new");
            ds.suggestionMode = ns.getBoolean("suggestion_mode");

            String workDir = DataStore.VUL4J_WORKDIR + Path.SEPARATOR + vulId;

            if (newProject) {
                if (Files.exists(Paths.get(workDir))) {
                    ShellUtils.execVul4JCmd("rm -rf " + workDir);
                }

                logger.debug(String.format("Checking out the vulnerability %s to %s...", vulId, workDir));
                ShellUtils.execVul4JCmd(String.format("vul4j checkout -i %s -d %s", vulId, workDir));

                if (!ds.suggestionMode) {
                    logger.debug(String.format("Pre-compiling the vulnerability %s...", vulId));
                    ShellUtils.execVul4JCmd(String.format("vul4j compile -d %s", workDir));
                }
            }

            Gson gson = new Gson();
            JsonObject jsonObj = gson.fromJson(FileHelper.readFile(
                    String.format("%s/VUL4J/vulnerability_info.json", workDir)), JsonObject.class);

            ds.bugId = vulId;
            ds.projectPath = workDir;

            ds.cweID = jsonObj.get("cwe_id").getAsString();

            ds.srcPath = jsonObj.get("src_dir").getAsString();
            if (ds.suggestionMode && ds.bugId.startsWith("VUL4JL-")) {
                List<String> srcPathOpts = Arrays.asList("src/main/java/", "src/java/", "src/", "java/", "./");
                String originSrcPath = ds.srcPath;
                for (String srcPathOpt : srcPathOpts) {
                    // special cases
                    if (ds.bugId.equals("VUL4JL-66")) srcPathOpt = "./";

                    ds.srcPath = originSrcPath + srcPathOpt;
                    if (new File(ds.getAbsSrcPath()).exists()) {
                        break;
                    }
                }
            }

            ds.testSrcPath = jsonObj.get("test_dir").getAsString();
            ds.classPath = jsonObj.get("src_classes_dir").getAsString();
            ds.testClassPath = jsonObj.get("test_classes_dir").getAsString();

            ds.cmdTestFailing = jsonObj.get("test_cmd").getAsString() + " " + jsonObj.get("cmd_options").getAsString();
            ds.cmdTestAll = jsonObj.get("test_all_cmd").getAsString() + " " + jsonObj.get("cmd_options").getAsString();

            if (!ds.suggestionMode) {
                String cp = ShellUtils.execVul4JCmd(String.format("vul4j classpath -d %s", workDir));
                cp = cp.trim();
                if (cp.startsWith("'")) cp = cp.substring(1);
                if (cp.endsWith("'")) cp = cp.substring(0, cp.length() - 1);
                ds.extraClasspath = cp;
            }

            String jvmVersion = jsonObj.get("compliance_level").getAsString();
            if ("7".equals(jvmVersion)) {
                ds.jvmHome = DataStore.JAVA_7_HOME;
            } else if ("11".equals(jvmVersion)) {
                ds.jvmHome = DataStore.JAVA_11_HOME;
            } else {
                ds.jvmHome = DataStore.JAVA_8_HOME;
            }

            String failedTestsAsStr = jsonObj.get("failing_tests").getAsString();
            if (!failedTestsAsStr.isEmpty()) {
                for (String failedTest : failedTestsAsStr.split(",")) {
                    if (!ds.failedTests.contains(failedTest)) {
                        ds.failedTests.add(failedTest);
                    }
                }
            }

            ds.bugDataPath = DataStore.BUGDATA_PATH + "/" + vulId;
            if (!Files.exists(Paths.get(ds.bugDataPath))) {
                System.err.println("Bug data folder not found!");
                System.exit(1);
            }

            return ds;
        } catch (ArgumentParserException e) {
            parser.handleError(e);
            System.exit(1);
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
        return null;
    }
}
