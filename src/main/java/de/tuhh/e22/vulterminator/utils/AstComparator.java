package de.tuhh.e22.vulterminator.utils;

import com.github.javaparser.ParseProblemException;
import de.tuhh.e22.vulterminator.ast.ASTGenerator;
import de.tuhh.e22.vulterminator.ast.ITree;
import de.tuhh.e22.vulterminator.ast.generator.ExpJdtTreeGenerator;
import de.tuhh.e22.vulterminator.fixpattern.context.ContextReader;
import edu.wm.cs.src2abs.AbstractorManager;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;

public class AstComparator {

    private static final Logger logger = LoggerFactory.getLogger(AstComparator.class);

    private float similarityScore;
    private float maxSimilarityScore;

    public static final float SIMILARITY_THRESHOLD = 0.9f;

    public boolean checkSimilarity(String lhsCode, String rhsCode) {
        try {
            compare(lhsCode, rhsCode);
            return (similarityScore / maxSimilarityScore) > SIMILARITY_THRESHOLD;
        } catch (IOException e) {
            logger.error("Error while computing similarity: " + e.getMessage());
            return false;
        }
    }

    public void compare(String lhsCode, String rhsCode) throws IOException {
        lhsCode = lhsCode
                .replace("\\", "/")
                .replaceAll("/+", "/")
                .replace(".class", "");
        rhsCode = rhsCode
                .replace("\\", "/")
                .replaceAll("/+", "/")
                .replace(".class", "");
        ;

        try {
            AbstractorManager abstractor = new AbstractorManager();
            String abstractCodeA = abstractor.abstractCodeBlock(lhsCode);
            String abstractCodeB = abstractor.abstractCodeBlock(rhsCode);

            ITree lhsRoot = new ExpJdtTreeGenerator()
                    .generateFromCodeString("public class DummyClass { public void fooMethod() {" + abstractCodeA + "}}")
                    .getRoot()
                    .getChild(0).getChild(2).getChild(3);
            ITree rhsRoot = new ExpJdtTreeGenerator()
                    .generateFromCodeString("public class DummyClass { public void fooMethod() {" + abstractCodeB + "}}")
                    .getRoot()
                    .getChild(0).getChild(2).getChild(3);

            // do BFS traversal on both trees
            computeSimilarity(lhsRoot, rhsRoot);
        } catch (ParseProblemException ex) {
            ITree lhsCu = new ASTGenerator().generateTreeForCodeFragment(lhsCode, ASTGenerator.TokenType.EXP_JDT);
            ITree rhsCu = new ASTGenerator().generateTreeForCodeFragment(rhsCode, ASTGenerator.TokenType.EXP_JDT);

            if (Checker.isMethodDeclaration(lhsCu.getType()) && Checker.isMethodDeclaration(rhsCu.getType())) {
                String lhsMethodName = ContextReader.readMethodName(lhsCu);
                String rhsMethodName = ContextReader.readMethodName(rhsCu);

                maxSimilarityScore = 1.0f;
                similarityScore = lhsMethodName.equals(rhsMethodName) ? 1.0f : 0.0f;
            }
        } catch (Exception e) {
            logger.debug("Error while computing the vulnerable location similarities. Set similarity score to 0.");
        }
    }

    private void computeSimilarity(ITree lhsNode, ITree rhsNode) {
        boolean nodeTypeCheck = lhsNode.getType() == rhsNode.getType(); // compare node type
        maxSimilarityScore += Math.min(lhsNode.getHeight(), rhsNode.getHeight());

        if (nodeTypeCheck) {
            similarityScore += Math.min(lhsNode.getHeight(), rhsNode.getHeight());
        }

        // compare node name in case the nodes are all leaf: e.g., variable name, type, etc.
        if (lhsNode.isLeaf() && rhsNode.isLeaf()) {
            String lhsLabel = lhsNode.getLabel();
            String rhsLabel = rhsNode.getLabel();

            if (lhsLabel.contains("_")) {
                lhsLabel = lhsLabel.split("_")[0];
            }

            if (rhsLabel.contains("_")) {
                rhsLabel = rhsLabel.split("_")[0];
            }

            boolean nodeNameCheck = lhsLabel.equals(rhsLabel);
            maxSimilarityScore += Math.min(lhsNode.getHeight(), rhsNode.getHeight());
            if (nodeNameCheck) {
                similarityScore += Math.min(lhsNode.getHeight(), rhsNode.getHeight());
            }
        }

        if (!lhsNode.isLeaf() && !rhsNode.isLeaf()) {
            // compare node name in case the nodes are method calls,...
            if (nodeTypeCheck &&
                    (Checker.isMethodInvocation(lhsNode.getType()))) {
                boolean nodeNameCheck = lhsNode.getLabel().equals(rhsNode.getLabel());
                maxSimilarityScore += Math.min(lhsNode.getHeight(), rhsNode.getHeight());
                if (nodeNameCheck) {
                    similarityScore += Math.min(lhsNode.getHeight(), rhsNode.getHeight());
                }
            }

            int minNumChildren = Math.min(lhsNode.getChildren().size(), rhsNode.getChildren().size());
            for (int i = 0; i < minNumChildren; i++) {
                computeSimilarity(lhsNode.getChild(i), rhsNode.getChild(i));
            }
        }
    }

    public static void main(String[] args) throws IOException {
        AstComparator astComparator = new AstComparator();

//        astComparator.compare(
//            "File file = new File(outputDir, name);",
//            "File destFile = new File(parentDirectory, dirs[dirs.length - 1]);");
//
//        astComparator.compare(
//            "final Yaml yaml = new Yaml(options);",
//            "final Yaml yaml = new Yaml();");

//        astComparator.compare(
//            "parser.setFeature(\"http://apache.org/xml/features/nonvalidating/load-external-dtd\", false);",
//            "parser.setFeature(\"http://\\apache.org/xml/features/nonvalidating/load-external-dtd\", false);");

        astComparator.compare(
                "String restricted = configuration.getParameters().get(HTMLCleanerConfiguration.RESTRICTED);",
                "return getSnakeYaml().loadAs(new FileReader(f), clazz);");
    }
}
