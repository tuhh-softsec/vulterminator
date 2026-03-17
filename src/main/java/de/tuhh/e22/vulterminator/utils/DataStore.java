package de.tuhh.e22.vulterminator.utils;

import java.io.File;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static java.util.Map.entry;

public class DataStore {

    // Default
    public static String JAVA_7_HOME = "";
    public static String JAVA_8_HOME = "";
    public static String JAVA_11_HOME = "";

    public static String VENV_ROOT = "";
    public static String VUL4J_WORKDIR = "";
    public static String VULTERMINATOR_ROOT = "";
    public static String UNIXCODER_ROOT = "";

    // On Server
    static {
        JAVA_7_HOME = "/opt/jdk1.7.0_80";
        JAVA_8_HOME = "/usr/lib/jvm/java-1.8.0-amazon-corretto";
        JAVA_11_HOME = "/usr/lib/jvm/java-11-openjdk-amd64";

        VENV_ROOT = "/home/cuong/venv/bin/activate";
        VUL4J_WORKDIR = "/home/cuong/tmp";
        VULTERMINATOR_ROOT = "/home/cuong/VulTerminator";
        UNIXCODER_ROOT = VULTERMINATOR_ROOT + "/VulTerminator_Training/unixcoder";
    }

    public static final String VUL4J_VENV = VENV_ROOT;
    public static final String VUL_TERMINATOR_VENV = VENV_ROOT;

    public static final String BUGDATA_PATH = VULTERMINATOR_ROOT + "/bug_data";
    public static final String outputPath = VULTERMINATOR_ROOT + "/generated_patches/";
    public static final String TEMP_FILES_PATH = VULTERMINATOR_ROOT + "/.temp/";

    public static final long SHELL_RUN_TIMEOUT = 14400L; // 4 hours

    public String projectPath = "";
    public List<String> failedTests = new ArrayList<>();

    public String cweID = "";

    public String classPath = "";
    public String testClassPath = "";
    public String srcPath = "";
    public String testSrcPath = "";
    public boolean suggestionMode = false;

    public String getAbsClassPath() {
        return this.projectPath + File.separator + classPath;
    }

    public String getAbsTestClassPath() {
        return this.projectPath + File.separator + testClassPath;
    }

    public String getAbsSrcPath() {
        return this.projectPath + File.separator + srcPath;
    }

    public String getAbsTestSrcPath() {
        return this.projectPath + File.separator + testSrcPath;
    }

    public boolean checkProjectDirectories() {
        if (!suggestionMode && !new File(getAbsClassPath()).exists()) {
            System.err.println("Class path: " + getAbsClassPath() + " does not exist!");
            return false;
        }
        if (!new File(getAbsSrcPath()).exists()) {
            System.err.println("Source code path: " + getAbsSrcPath() + " does not exist!");
            return false;
        }
        if (!suggestionMode && !new File(getAbsTestClassPath()).exists()) {
            System.err.println("Test class path: " + getAbsTestClassPath() + " does not exist!");
            return false;
        }
        if (!suggestionMode && !new File(getAbsTestSrcPath()).exists()) {
            System.err.println("Test source path: " + getAbsTestSrcPath() + " does not exist!");
            return false;
        }
        return true;
    }

    // paths to the libs
    public String extraClasspath = "";

    public String cmdTestFailing = "";
    public String cmdTestAll = "";
    public String bugDataPath = "";
    public String jvmHome = JAVA_8_HOME;
    public String bugId = "";

    public static final Map<String, String> CWE_TO_NAME = Map.<String, String>ofEntries(
            entry("CWE-22", "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')"),
            entry("CWE-79", "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')"),
            entry("CWE-310", "Cryptographic Issues"),
            entry("CWE-287", "Improper Authentication"),
            entry("CWE-264", "Permissions, Privileges, and Access Controls"),
            entry("CWE-284", "Improper Access Control"),
            entry("CWE-20", "Improper Input Validation"),
            entry("CWE-200", "Exposure of Sensitive Information to an Unauthorized Actor"),
            entry("CWE-835", "Loop with Unreachable Exit Condition ('Infinite Loop')"),
            entry("CWE-863", "Incorrect Authorization"),
            entry("CWE-74", "Improper Neutralization of Special Elements in Output Used by a Downstream Component ('Injection')"),
            entry("CWE-532", "Insertion of Sensitive Information into Log File"),
            entry("CWE-444", "Inconsistent Interpretation of HTTP Requests ('HTTP Request/Response Smuggling')"),
            entry("CWE-94", "Improper Control of Generation of Code ('Code Injection')"),
            entry("CWE-611", "Improper Restriction of XML External Entity Reference"),
            entry("CWE-918", "Server-Side Request Forgery (SSRF)"),
            entry("CWE-400", "Uncontrolled Resource Consumption"),
            entry("CWE-326", "Inadequate Encryption Strength"),
            entry("CWE-1333", "Inefficient Regular Expression Complexity"),
            entry("CWE-269", "Improper Privilege Management"),
            entry("CWE-639", "Authorization Bypass Through User-Controlled Key"),
            entry("CWE-502", "Deserialization of Untrusted Data"),
            entry("CWE-89", "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')"),
            entry("CWE-352", "Cross-Site Request Forgery (CSRF)"),
            entry("CWE-78", "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')"),
            entry("CWE-787", "Out-of-bounds Write"),
            entry("CWE-798", "Use of Hard-coded Credentials"),
            entry("CWE-295", "Improper Certificate Validation"),
            entry("CWE-428", "Unquoted Search Path or Element"),
            entry("CWE-378", "Creation of Temporary File With Insecure Permissions"),
            entry("CWE-1321", "Improperly Controlled Modification of Object Prototype Attributes ('Prototype Pollution')"),
            entry("CWE-613", "Insufficient Session Expiration"),
            entry("CWE-401", "Missing Release of Memory after Effective Lifetime"),
            entry("CWE-252", "Unchecked Return Value"),
            entry("CWE-668", "Exposure of Resource to Wrong Sphere"),
            entry("CWE-377", "Insecure Temporary File"),
            entry("CWE-521", "Weak Password Requirements"),
            entry("CWE-113", "Improper Neutralization of CRLF Sequences in HTTP Headers ('HTTP Request/Response Splitting')"),
            entry("CWE-362", "Concurrent Execution using Shared Resource with Improper Synchronization ('Race Condition')"),
            entry("CWE-203", "Observable Discrepancy"),
            entry("CWE-1021", "Improper Restriction of Rendered UI Layers or Frames"),
            entry("CWE-681", "Incorrect Conversion between Numeric Types"),
            entry("CWE-862", "Missing Authorization"),
            entry("CWE-1188", "Insecure Default Initialization of Resource"),
            entry("CWE-346", "Origin Validation Error"),
            entry("CWE-601", "URL Redirection to Untrusted Site ('Open Redirect')"),
            entry("CWE-184", "Incomplete List of Disallowed Inputs"),
            entry("CWE-338", "Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG)"),
            entry("CWE-755", "Improper Handling of Exceptional Conditions"),
            entry("CWE-770", "Allocation of Resources Without Limits or Throttling"),
            entry("CWE-640", "Weak Password Recovery Mechanism for Forgotten Password"),
            entry("CWE-209", "Generation of Error Message Containing Sensitive Information"),
            entry("CWE-77", "Improper Neutralization of Special Elements used in a Command ('Command Injection')"),
            entry("CWE-917", "Improper Neutralization of Special Elements used in an Expression Language Statement ('Expression La"),
            entry("CWE-75", "Failure to Sanitize Special Elements into a Different Plane (Special Element Injection)"),
            entry("CWE-276", "Incorrect Default Permissions"),
            entry("CWE-330", "Use of Insufficiently Random Values"),
            entry("CWE-538", "Insertion of Sensitive Information into Externally-Accessible File or Directory"),
            entry("CWE-552", "Files or Directories Accessible to External Parties"),
            entry("CWE-840", "Insufficient Information"),
            entry("CWE-732", "Incorrect Permission Assignment for Critical Resource"),
            entry("CWE-436", "Interpretation Conflict"),
            entry("CWE-306", "Missing Authentication for Critical Function"),
            entry("CWE-434", "Unrestricted Upload of File with Dangerous Type"),
            entry("CWE-754", "Improper Check for Unusual or Exceptional Conditions"),
            entry("CWE-116", "Improper Encoding or Escaping of Output"),
            entry("CWE-254", "7PK - Security Features"),
            entry("CWE-345", "Insufficient Verification of Data Authenticity"),
            entry("CWE-522", "Insufficiently Protected Credentials"),
            entry("CWE-332", "Insufficient Entropy in PRNG"),
            entry("CWE-19", "Data Processing Errors"),
            entry("CWE-281", "Improper Preservation of Permissions")
    );
}
