package de.tuhh.e22.vulterminator.engine;

import de.tuhh.e22.vulterminator.fixpattern.FixPattern;
import de.tuhh.e22.vulterminator.fixpattern.context.ContextReader;
import de.tuhh.e22.vulterminator.fixpattern.tbar.*;
import de.tuhh.e22.vulterminator.fixpattern.vulterminator.*;
import de.tuhh.e22.vulterminator.fl.SuspiciousNode;
import de.tuhh.e22.vulterminator.fl.SuspiciousPosition;
import de.tuhh.e22.vulterminator.patch.Patch;
import de.tuhh.e22.vulterminator.utils.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.*;

public class VulTerminatorRepairEngine extends RepairEngine {

    private static final Logger logger = LoggerFactory.getLogger(VulTerminatorRepairEngine.class);

    public VulTerminatorRepairEngine(DataStore ds) {
        super(ds);
    }

    @Override
    public void repair() {
        if (!ds.checkProjectDirectories()) {
            return;
        }

        // Read suspicious positions.
        List<SuspiciousPosition> suspiciousCodeList = faultLocalization();

        if (suspiciousCodeList == null) return;

        List<SuspiciousNode> scns = new ArrayList<>();
        for (SuspiciousPosition suspiciousCode : suspiciousCodeList) {
            scns.addAll(parseSuspiciousCode(suspiciousCode));
        }

        List<List<SuspiciousNode>> similarScnGroups = groupSimilarSuspiciousNodes(scns);

        if (ds.suggestionMode) {
            logger.info("REPAIR ENGINE RUNNING IN: SUGGESTION MODE");
        } else {
            logger.info("REPAIR ENGINE RUNNING IN: NORMAL MODE");
        }
        logger.info("START REPAIRING...");

        if (!ds.suggestionMode) {
            for (List<SuspiciousNode> scnGroup : similarScnGroups) {
                logger.debug("-----------------------------------------------------");
                logger.debug("Faulty line group:");
                for (SuspiciousNode scn : scnGroup) {
                    logger.debug("--> " + scn.suspiciousJavaFile + ":" + scn.buggyLine);
                    logger.debug("Suspicious Code:\n" + scn.suspCodeStr);
                }
                logger.debug("-----------------------------------------------------");
                if (doRepairMultipleLocation(scnGroup)) {
                    break;
                }
            }
        } else {
            for (List<SuspiciousNode> scnGroup : similarScnGroups) {
                logger.debug("-----------------------------------------------------");
                logger.debug("Faulty line group:");
                for (SuspiciousNode scn : scnGroup) {
                    logger.debug("--> " + scn.suspiciousJavaFile + ":" + scn.buggyLine);
                    logger.debug("Suspicious Code:\n" + scn.suspCodeStr);
                }
                logger.debug("-----------------------------------------------------");
                doRepairMultipleLocationSuggestionMode(scnGroup);
            }
        }

        if (!ds.suggestionMode) {
            List<SuspiciousNode> triedSuspNode = new ArrayList<>();
            Set<String> triedCompilingMap = new HashSet<>();
            for (SuspiciousNode scn : scns) {
                if (triedSuspNode.contains(scn)) continue;
                triedSuspNode.add(scn);

                logger.debug("-----------------------------------------------------");
                logger.debug("Faulty line: " + scn.suspiciousJavaFile + ":" + scn.buggyLine);
                logger.debug("Suspicious Code:\n" + scn.suspCodeStr);
                logger.debug("-----------------------------------------------------");

                if (!triedCompilingMap.contains(scn.targetJavaFile.getAbsolutePath())) {
                    this.backup(scn.targetJavaFile, scn.javaBackup);
                    scn.targetClassFile.delete();
                    if (!compile(scn.targetJavaFile.getAbsolutePath(), scn.targetClassFile)) {
                        logger.debug("Please make sure the project is compilable first!");
                        return;
                    }
                    this.restore(scn.targetJavaFile, scn.javaBackup);
                    triedCompilingMap.add(scn.targetJavaFile.getAbsolutePath());
                }

                if (doRepairSingleLocation(scn)) {
                    break;
                }
            }
        } else {
            for (SuspiciousNode scn : scns) {
                logger.debug("-----------------------------------------------------");
                logger.debug("Faulty line: " + scn.suspiciousJavaFile + ":" + scn.buggyLine);
                logger.debug("Suspicious Code:\n" + scn.suspCodeStr);
                logger.debug("-----------------------------------------------------");

                doRepairSingleLocationSuggestionMode(scn);
            }
        }

        this.clean();
        logger.debug("END REPAIR!");
    }

    private void doRepairMultipleLocationSuggestionMode(List<SuspiciousNode> scnGroup) {
        SuspiciousNode fstScn = scnGroup.get(0);

        this.backup(fstScn.targetJavaFile, fstScn.javaBackup);

        // Parse context information of the suspicious code.
        List<Integer> contextInfoList = readAllNodeTypes(fstScn.suspCodeAstNode);
        List<Integer> distinctContextInfo = new ArrayList<>();
        for (Integer contInfo : contextInfoList) {
            if (!distinctContextInfo.contains(contInfo) && !Checker.isBlock(contInfo)) {
                distinctContextInfo.add(contInfo);
            }
        }

        List<FixPattern> suggestedFPs = selectFixPatterns(fstScn, distinctContextInfo);
        suggestedFPs.forEach(x -> x.setCweID(ds.cweID));
        suggestedFPs.forEach(x -> x.setSuggestionMode(true));

        for (FixPattern suggestedFP : suggestedFPs) {
            List<List<Patch>> patches = new ArrayList<>();
            for (SuspiciousNode scn : scnGroup) {
                FixPattern fp = FixPattern.clone(suggestedFP);

                List<Patch> generatedPatches = generatePatches(fp, scn);
                if (generatedPatches.isEmpty()) {
                    break;
                }

                if (patches.isEmpty()) {
                    for (Patch ignored : generatedPatches) {
                        patches.add(new ArrayList<>());
                    }
                }

                for (int i = 0; i < generatedPatches.size(); i++) {
                    Patch p = generatedPatches.get(i);
                    p.buggyFileName = scn.suspiciousJavaFile;

                    patches.get(i).add(p);
                }
            }

            for (List<Patch> patchGroup : patches) {
                applyPatchGroup(patchGroup, scnGroup);

                String patchCandidateStr = TestUtils.diff(fstScn.targetJavaFile, fstScn.javaBackup, ds.bugId);
                assert patchCandidateStr != null;
                patchId++;
                logger.debug("--> [" + patchGroup.get(0).getFixPattern() + "] Patch Candidate " + patchId + ":\n" + patchCandidateStr.substring(8));
            }
        }
        this.restore(fstScn.targetJavaFile, fstScn.javaBackup);
    }

    private boolean doRepairMultipleLocation(List<SuspiciousNode> scnGroup) {
        SuspiciousNode fstScn = scnGroup.get(0);

        this.backup(fstScn.targetJavaFile, fstScn.targetClassFile, fstScn.javaBackup, fstScn.classBackup);

        // Parse context information of the suspicious code.
        List<Integer> contextInfoList = readAllNodeTypes(fstScn.suspCodeAstNode);
        List<Integer> distinctContextInfo = new ArrayList<>();
        for (Integer contInfo : contextInfoList) {
            if (!distinctContextInfo.contains(contInfo) && !Checker.isBlock(contInfo)) {
                distinctContextInfo.add(contInfo);
            }
        }

        List<FixPattern> suggestedFPs = selectFixPatterns(fstScn, distinctContextInfo);
        suggestedFPs.forEach(x -> x.setCweID(ds.cweID));

        for (FixPattern suggestedFP : suggestedFPs) {
            List<List<Patch>> patches = new ArrayList<>();
            for (SuspiciousNode scn : scnGroup) {
                FixPattern fp = FixPattern.clone(suggestedFP);

                List<Patch> generatedPatches = generatePatches(fp, scn);
                if (generatedPatches.isEmpty()) {
                    break;
                }

                if (patches.isEmpty()) {
                    for (Patch ignored : generatedPatches) {
                        patches.add(new ArrayList<>());
                    }
                }

                for (int i = 0; i < generatedPatches.size(); i++) {
                    Patch p = generatedPatches.get(i);
                    p.buggyFileName = scn.suspiciousJavaFile;

                    patches.get(i).add(p);
                }
            }

            for (List<Patch> patchGroup : patches) {
                fstScn.targetClassFile.delete();

                applyPatchGroup(patchGroup, scnGroup);

                String patchCandidateStr = TestUtils.diff(fstScn.targetJavaFile, fstScn.javaBackup, ds.bugId);
                assert patchCandidateStr != null;
                patchId++;
                logger.debug("--> [" + patchGroup.get(0).getFixPattern() + "] Patch Candidate " + patchId + ":\n" + patchCandidateStr.substring(8));

                boolean validated = validatePatch(fstScn);
                if (!validated) {
                    continue;
                }

                logger.debug("Successfully repair the vulnerability!");
                logger.debug("-----------------------------------------------------");
                logger.debug("Final Patch:\n" + patchCandidateStr);
                logger.debug("-----------------------------------------------------");
                this.outputPatch(patchCandidateStr, scnGroup.toArray(new SuspiciousNode[]{}));

                this.restore(fstScn.targetJavaFile, fstScn.targetClassFile, fstScn.javaBackup, fstScn.classBackup);
                this.clean();
                return true;
            }
        }
        this.restore(fstScn.targetJavaFile, fstScn.targetClassFile, fstScn.javaBackup, fstScn.classBackup);
        return false;
    }

    private void doRepairSingleLocationSuggestionMode(SuspiciousNode scn) {
        this.backup(scn.targetJavaFile, scn.javaBackup);

        // Parse context information of the suspicious code.
        List<Integer> contextInfoList = readAllNodeTypes(scn.suspCodeAstNode);
        List<Integer> distinctContextInfo = new ArrayList<>();
        for (Integer contInfo : contextInfoList) {
            if (!distinctContextInfo.contains(contInfo) && !Checker.isBlock(contInfo)) {
                distinctContextInfo.add(contInfo);
            }
        }

        List<FixPattern> fixPatterns = selectFixPatterns(scn, distinctContextInfo);
        logger.debug("Chosen Fix Patterns: " + fixPatterns.stream().map(FixPattern::getName).toList());

        fixPatterns.forEach(x -> x.setSuggestionMode(true));
        fixPatterns.forEach(x -> x.setCweID(ds.cweID));

        List<Patch> appliedPatches = new ArrayList<>();
        for (FixPattern fp : fixPatterns) {
            List<Patch> generatedPatches = generatePatches(fp, scn);

            for (Patch patch : generatedPatches) {
                patch.buggyFileName = scn.suspiciousJavaFile;
                if (appliedPatches.contains(patch)) {
                    continue;
                }

                String buggyCode = patch.getBuggyCodeStr();
                if ("===StringIndexOutOfBoundsException===".equals(buggyCode)) continue;

                applyPatch(scn, patch, false);
                appliedPatches.add(patch);

                String patchCandidateStr = TestUtils.diff(scn.targetJavaFile, scn.javaBackup, ds.bugId);
                assert patchCandidateStr != null;
                patchId++;
                logger.debug("--> [" + patch.getFixPattern() + "] Patch Candidate " + patchId + ":\n" + patchCandidateStr.substring(8));
            }
        }

        this.restore(scn.targetJavaFile, scn.javaBackup);
    }

    private boolean doRepairSingleLocation(SuspiciousNode scn) {
        this.backup(scn.targetJavaFile, scn.targetClassFile, scn.javaBackup, scn.classBackup);

        // Parse context information of the suspicious code.
        List<Integer> contextInfoList = readAllNodeTypes(scn.suspCodeAstNode);
        List<Integer> distinctContextInfo = new ArrayList<>();
        for (Integer contInfo : contextInfoList) {
            if (!distinctContextInfo.contains(contInfo) && !Checker.isBlock(contInfo)) {
                distinctContextInfo.add(contInfo);
            }
        }

        List<FixPattern> fixPatterns = selectFixPatterns(scn, distinctContextInfo);
        fixPatterns.forEach(x -> x.setCweID(ds.cweID));
        logger.debug("Chosen Fix Patterns: " + fixPatterns.stream().map(FixPattern::getName).toList());

        List<Patch> appliedPatches = new ArrayList<>();
        for (FixPattern fp : fixPatterns) {
            List<Patch> generatedPatches = generatePatches(fp, scn);

            for (Patch patch : generatedPatches) {
                patch.buggyFileName = scn.suspiciousJavaFile;
                if (appliedPatches.contains(patch)) {
                    continue;
                }

                String buggyCode = patch.getBuggyCodeStr();
                String patchedCode = patch.getFixedCodeStr1();
                if ("===StringIndexOutOfBoundsException===".equals(buggyCode)) continue;
                scn.targetClassFile.delete();

                applyPatch(scn, patch, false);
                appliedPatches.add(patch);

                String patchCandidateStr = TestUtils.diff(scn.targetJavaFile, scn.javaBackup, ds.bugId);
                assert patchCandidateStr != null;
                patchId++;
                logger.debug("--> [" + patch.getFixPattern() + "] Patch Candidate " + patchId + ":\n" + patchCandidateStr.substring(8));

                boolean validated = validatePatch(scn);
                if (!validated) {
                    continue;
                }

                logger.debug("Successfully repair the vulnerability!");
                logger.debug("-----------------------------------------------------");
                logger.debug("Final Patch:\n" + patchCandidateStr);
                logger.debug("-----------------------------------------------------");
                this.outputPatch(patchedCode, scn);

                this.restore(scn.targetJavaFile, scn.targetClassFile, scn.javaBackup, scn.classBackup);
                this.clean();
                return true;
            }
        }

        this.restore(scn.targetJavaFile, scn.targetClassFile, scn.javaBackup, scn.classBackup);
        return false;
    }

    private List<List<SuspiciousNode>> groupSimilarSuspiciousNodes(List<SuspiciousNode> scns) {
        List<List<SuspiciousNode>> res = new ArrayList<>();

        List<Set<Integer>> indexes = new ArrayList<>();

        for (int i = 0; i < scns.size() - 1; i++) {
            for (int j = i + 1; j < scns.size(); j++) {
                String lhsCode = scns.get(i).suspCodeStr;
                String rhsCode = scns.get(j).suspCodeStr;
                boolean fileLocationCheck = scns.get(i).suspiciousJavaFile.equals(scns.get(j).suspiciousJavaFile);
                boolean similarityCheck = new AstComparator().checkSimilarity(lhsCode, rhsCode);
                if (fileLocationCheck && similarityCheck) {
                    boolean added = false;
                    for (Set<Integer> idxSet : indexes) {
                        if (idxSet.contains(i) || idxSet.contains(j)) {
                            idxSet.add(i);
                            idxSet.add(j);
                            added = true;
                            break;
                        }
                    }
                    if (!added) {
                        Set<Integer> newIdxSet = new HashSet<>();
                        newIdxSet.add(i);
                        newIdxSet.add(j);
                        indexes.add(newIdxSet);
                    }
                }
            }
        }

        for (Set<Integer> idxSet : indexes) {
            List<SuspiciousNode> nodeList = new ArrayList<>();
            for (Integer idx : idxSet) {
                nodeList.add(scns.get(idx));
            }

            nodeList.sort(Comparator.comparingInt(o -> o.buggyLine));
            res.add(nodeList);
        }

        return res;
    }

    @Override
    protected List<FixPattern> selectFixPatterns(SuspiciousNode suspNode, List<Integer> distinctContextInfo) {
        List<FixPattern> fixPatterns = selectFixPatternsForSecurityBug(suspNode, distinctContextInfo);
        fixPatterns.addAll(selectFixPatternsForGeneralBug(suspNode, distinctContextInfo));
        return fixPatterns;
    }

    protected List<FixPattern> selectFixPatternsForSecurityBug(SuspiciousNode scn, List<Integer> distinctContextInfo) {
        boolean hasSanitizeInput = false;

        List<FixPattern> fixPatterns = new ArrayList<>();

        // Prioritize security specific patterns at first place
        // The selection here only depends on the assigned CWE type to the vulnerability
        if (!ds.cweID.isEmpty()) {
            if (CWEHelper.RANDOM_GENERATION.matches(ds.cweID)) {
                addFixPattern(fixPatterns, new SecureRandomInitializer());
            }
            if (CWEHelper.DESERIALIZATION.matches(ds.cweID)) {
                // SnakeYaml or other deserialization
                if (distinctContextInfo.stream().anyMatch(Checker::isClassInstanceCreation)) {
                    addFixPattern(fixPatterns, new SecureYamlInitializer());
                }
            }
            if (CWEHelper.XXE.matches(ds.cweID)) {
                if (distinctContextInfo.stream().anyMatch(i -> Checker.isClassInstanceCreation(i) || Checker.isMethodInvocation(i))) {
                    addFixPattern(fixPatterns, new XXEPreventer());
                }
            }
            if (CWEHelper.PATH_TRAVERSAL.matches(ds.cweID)) {
                addFixPattern(fixPatterns, new PathTraversalPreventer());
            }

            if (CWEHelper.INPUT_SANITIZATION.matches(ds.cweID)) {
                addFixPattern(fixPatterns, new AddMI_InputSanitizer());
                hasSanitizeInput = true;
            }
            if (CWEHelper.INFINITE_LOOP.matches(ds.cweID)) {
                addFixPattern(fixPatterns, new BreakInfiniteLoop());
            }
        }

        for (Integer contextInfo : distinctContextInfo) {
            if (distinctContextInfo.stream().anyMatch(i -> Checker.isClassInstanceCreation(i) || Checker.isMethodInvocation(i))) {
                addFixPattern(fixPatterns, new XXEPreventer());
            }

            if (Checker.isClassInstanceCreation(contextInfo)) {
                addFixPattern(fixPatterns, new SecureRandomInitializer());
                addFixPattern(fixPatterns, new SecureYamlInitializer());
            }

            if (Checker.isMethodInvocation(contextInfo)) {
                if (!hasSanitizeInput) addFixPattern(fixPatterns, new AddMI_InputSanitizer());
            }
        }

        // Check for Secure File if createTempFile() method invocation exists
        addFixPattern(fixPatterns, new SecureTempFileEnforcer());

        // Check for Path Traversal with if there are some file paths
        addFixPattern(fixPatterns, new PathTraversalPreventer());

        addFixPattern(fixPatterns, new BreakInfiniteLoop());

        addFixPattern(fixPatterns, new AddMI_InputSanitizer());

        addFixPattern(fixPatterns, new AddIf_ThrowException());

        addFixPattern(fixPatterns, new AddIf_Return());

        // If you cannot fix the vulnerability, eliminate it by removing code :)
        addFixPattern(fixPatterns, new SensitiveInfoRemover());

        return fixPatterns;
    }

    protected void addFixPattern(List<FixPattern> patterns, FixPattern newPattern) {
        long countExisting = patterns.stream().filter(p -> p.getName().equals(newPattern.getName())).count();
        if (countExisting == 0) patterns.add(newPattern);
    }

    protected List<FixPattern> selectFixPatternsForGeneralBug(SuspiciousNode scn, List<Integer> distinctContextInfo) {
        List<FixPattern> fixPatterns = new ArrayList<>();

        if (!Checker.isMethodDeclaration(scn.suspCodeAstNode.getType())) {
            boolean nullChecked = false;
            boolean typeChanged = false;
            boolean methodChanged = false;
            boolean operator = false;

            for (Integer contextInfo : distinctContextInfo) {
                if (Checker.isCastExpression(contextInfo)) {
                    addFixPattern(fixPatterns, new ClassCastChecker());
                    if (!typeChanged) {
                        typeChanged = true;
                        addFixPattern(fixPatterns, new DataTypeReplacer());
                    }
                } else if (Checker.isClassInstanceCreation(contextInfo)) {
                    if (!methodChanged) {
                        methodChanged = true;
                        addFixPattern(fixPatterns, new MethodInvocationMutator());
                    }
                } else if (Checker.isIfStatement(contextInfo) || Checker.isDoStatement(contextInfo) || Checker.isWhileStatement(contextInfo)) {
                    if (Checker.isInfixExpression(scn.suspCodeAstNode.getChild(0).getType()) && !operator) {
                        operator = true;
                        addFixPattern(fixPatterns, new OperatorMutator(0));
                    }
                    addFixPattern(fixPatterns, new ConditionalExpressionMutator(2));
                } else if (Checker.isConditionalExpression(contextInfo)) {
                    addFixPattern(fixPatterns, new ConditionalExpressionMutator(0));
                } else if (Checker.isCatchClause(contextInfo) || Checker.isVariableDeclarationStatement(contextInfo)) {
                    if (!typeChanged) {
                        typeChanged = true;
                        addFixPattern(fixPatterns, new DataTypeReplacer());
                    }
                } else if (Checker.isInfixExpression(contextInfo)) {
                    addFixPattern(fixPatterns, new ICASTIdivCastToDouble());

                    if (!operator) {
                        operator = true;
                        addFixPattern(fixPatterns, new OperatorMutator(0));
                    }

                    addFixPattern(fixPatterns, new ConditionalExpressionMutator(1));

                    addFixPattern(fixPatterns, new OperatorMutator(4));
                } else if (Checker.isBooleanLiteral(contextInfo) || Checker.isNumberLiteral(contextInfo) || Checker.isCharacterLiteral(contextInfo) || Checker.isStringLiteral(contextInfo)) {
                    addFixPattern(fixPatterns, new LiteralExpressionMutator());
                } else if (Checker.isMethodInvocation(contextInfo) || Checker.isConstructorInvocation(contextInfo) || Checker.isSuperConstructorInvocation(contextInfo)) {
                    if (!methodChanged) {
                        methodChanged = true;
                        addFixPattern(fixPatterns, new MethodInvocationMutator());
                    }

                    if (Checker.isMethodInvocation(contextInfo)) {
                        addFixPattern(fixPatterns, new NPEqualsShouldHandleNullArgument());

                        addFixPattern(fixPatterns, new RangeChecker(false));
                    }
                } else if (Checker.isAssignment(contextInfo)) {
                    addFixPattern(fixPatterns, new OperatorMutator(2));
                } else if (Checker.isInstanceofExpression(contextInfo)) {
                    addFixPattern(fixPatterns, new OperatorMutator(5));
                } else if (Checker.isArrayAccess(contextInfo)) {
                    addFixPattern(fixPatterns, new RangeChecker(true));
                } else if (Checker.isReturnStatement(contextInfo)) {
                    String returnType = ContextReader.readMethodReturnType(scn.suspCodeAstNode);

                    if ("boolean".equalsIgnoreCase(returnType)) {
                        addFixPattern(fixPatterns, new ConditionalExpressionMutator(2));
                    } else {
                        addFixPattern(fixPatterns, new ReturnStatementMutator(returnType));
                    }
                } else if (Checker.isSimpleName(contextInfo) || Checker.isQualifiedName(contextInfo)) {
                    addFixPattern(fixPatterns, new VariableReplacer());

                    if (!nullChecked) {
                        nullChecked = true;
                        addFixPattern(fixPatterns, new NullPointerChecker());
                    }
                }
            }

            if (!nullChecked) {
                nullChecked = true;
                addFixPattern(fixPatterns, new NullPointerChecker());
            }

            addFixPattern(fixPatterns, new StatementMover());

            addFixPattern(fixPatterns, new StatementRemover());

            addFixPattern(fixPatterns, new StatementInserter());
        } else {
            addFixPattern(fixPatterns, new StatementRemover());
        }

        return fixPatterns;
    }
}
