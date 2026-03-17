package de.tuhh.e22.vulterminator.fixpattern.vulterminator;

import de.tuhh.e22.vulterminator.ast.ITree;
import de.tuhh.e22.vulterminator.fixpattern.tbar.StatementInserter;
import de.tuhh.e22.vulterminator.utils.Checker;

import java.util.List;

/**
 * The fix pattern is implemented based on the guidance of OWASP: https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html
 * javax.xml.stream.XMLInputFactory -> XMLInputFactory xmlIn = XMLInputFactory.newInstance();
 * javax.xml.transform.TransformerFactory -> private static final TransformerFactory TRANSFORMER_FACTORY = TransformerFactory.newInstance();
 * javax.xml.parsers.DocumentBuilderFactory -> DocumentBuilderFactory documentBuilderFactory = DocumentBuilderFactory.newInstance();
 * javax.xml.parsers.SAXParserFactory
 * org.dom4j.io.SAXReader -> SAXReader saxReader = new SAXReader();
 */
public class XXEPreventer extends StatementInserter {

    @Override
    public void generatePatches() {
        ITree suspTree = this.getSuspiciousCodeTree();

        boolean isFieldDeclaration = Checker.isFieldDeclaration(suspTree.getType());

        List<ITree> descendants = suspTree.getDescendants();
        for (ITree child : descendants) {
            String label = child.getLabel();
            // XMLInputFactory
            if ("XMLInputFactory.newInstance()".equals(label)) {
                ITree parent = child.getParent();
                ITree variable = getDefinedVariableNode(parent);
                String varNodeStr = variable.getLabel();

                String fixedCodeStr1 = varNodeStr + ".setProperty(\"javax.xml.stream.supportDTD\", false);";
                String fixedCodeStr2 = varNodeStr + ".setProperty(\"javax.xml.stream.isSupportingExternalEntities\", false);";
                String fixedCodeStr3 = fixedCodeStr1 + "\n\t" + fixedCodeStr2;
                this.insertContextBasedPatch(fixedCodeStr1, isFieldDeclaration);
                this.insertContextBasedPatch(fixedCodeStr2, isFieldDeclaration);
                this.insertContextBasedPatch(fixedCodeStr3, isFieldDeclaration);
                return;
            }
            // SAXParserFactory
            else if ("SAXParserFactory.newInstance()".equals(label)) {
                ITree parent = child.getParent();
                ITree variable = getDefinedVariableNode(parent);
                String varNodeStr = variable.getLabel();

                String fixedCodeStr1 = varNodeStr + ".setFeature(\"http://apache.org/xml/features/nonvalidating/load-external-dtd\", false);";
                String fixedCodeStr2 = varNodeStr + ".setFeature(\"http://xml.org/sax/features/external-parameter-entities\", false);";
                String fixedCodeStr3 = varNodeStr + ".setFeature(\"http://xml.org/sax/features/external-general-entities\", false);";
                String fixedCodeStr4 = fixedCodeStr1 + "\n\t" + fixedCodeStr2 + "\n\t" + fixedCodeStr3;
                this.insertContextBasedPatch(fixedCodeStr4, isFieldDeclaration);
                this.insertContextBasedPatch(fixedCodeStr1, isFieldDeclaration);
                this.insertContextBasedPatch(fixedCodeStr2, isFieldDeclaration);
                this.insertContextBasedPatch(fixedCodeStr3, isFieldDeclaration);
                return;
            } else if ("TransformerFactory.newInstance()".equals(label)) {
                ITree parent = child.getParent();
                ITree variable = getDefinedVariableNode(parent);
                String varNodeStr = variable.getLabel();

                String fixedCodeStr1 = varNodeStr + ".setFeature(\"http://javax.xml.XMLConstants/feature/secure-processing\", true);";
                String fixedCodeStr2 = varNodeStr + ".setAttribute(\"http://javax.xml.XMLConstants/property/accessExternalDTD\", \"\");";
                String fixedCodeStr3 = varNodeStr + ".setAttribute(\"http://http://javax.xml.XMLConstants/property/accessExternalStylesheet\", \"\");";
                this.insertContextBasedPatch(fixedCodeStr1, isFieldDeclaration);
                this.insertContextBasedPatch(fixedCodeStr2 + "\n\t" + fixedCodeStr3, isFieldDeclaration);
                this.insertContextBasedPatch(fixedCodeStr2, isFieldDeclaration);
                this.insertContextBasedPatch(fixedCodeStr3, isFieldDeclaration);
                return;
            }
            // DocumentBuilderFactory
            else if ("DocumentBuilderFactory.newInstance()".equals(label)) {
                ITree parent = child.getParent();
                ITree variable = getDefinedVariableNode(parent);
                String varNodeStr = variable.getLabel();

                String fixedCodeStr1 = varNodeStr + ".setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true);";
                String fixedCodeStr6 = varNodeStr + ".setFeature(\"http://javax.xml.XMLConstants/feature/secure-processing\", true);";
                String fixedCodeStr2 = varNodeStr + ".setFeature(\"http://apache.org/xml/features/nonvalidating/load-external-dtd\", false);";
                String fixedCodeStr3 = varNodeStr + ".setFeature(\"http://xml.org/sax/features/external-general-entities\", false);";
                String fixedCodeStr4 = varNodeStr + ".setFeature(\"http://xml.org/sax/features/external-parameter-entities\", false);";
                String fixedCodeStr5 = fixedCodeStr3 + "\n\t" + fixedCodeStr4;
                this.insertContextBasedPatch(fixedCodeStr1, isFieldDeclaration);
                this.insertContextBasedPatch(fixedCodeStr6, isFieldDeclaration);
                this.insertContextBasedPatch(fixedCodeStr1 + "\n\t" + fixedCodeStr2, isFieldDeclaration);
                this.insertContextBasedPatch(fixedCodeStr5, isFieldDeclaration);
                this.insertContextBasedPatch(fixedCodeStr5 + "\n\t" + fixedCodeStr2, isFieldDeclaration);
                return;
            }
            // SchemaFactory
            else if (Checker.isMethodInvocation(child.getType()) && label.contains("SchemaFactory.newInstance(")) {
                ITree parent = child.getParent();
                ITree variable = getDefinedVariableNode(parent);
                String varNodeStr = variable.getLabel();

                String fixedCodeStr1 = varNodeStr + ".setFeature(\"http://javax.xml.XMLConstants/feature/secure-processing\", true);";
                String fixedCodeStr2 = varNodeStr + ".setProperty(\"http://javax.xml.XMLConstants/property/accessExternalDTD\", \"\");";
                String fixedCodeStr3 = varNodeStr + ".setProperty(\"http://http://javax.xml.XMLConstants/property/accessExternalStylesheet\", \"\");";
                this.insertContextBasedPatch(fixedCodeStr1, isFieldDeclaration);
                this.insertContextBasedPatch(fixedCodeStr2, isFieldDeclaration);
                this.insertContextBasedPatch(fixedCodeStr3, isFieldDeclaration);
                return;
            }
            // SAXReader
            else if ("SAXReader[]".equals(label) && Checker.isClassInstanceCreation(child.getType())) {
                ITree parent = child.getParent();
                ITree variable = getDefinedVariableNode(parent);
                String varNodeStr = variable.getLabel();

                String fixedCodeStr1 = varNodeStr + ".setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true);";
                String fixedCodeStr2 = varNodeStr + ".setFeature(\"http://xml.org/sax/features/external-parameter-entities\", false);";
                String fixedCodeStr3 = varNodeStr + ".setFeature(\"http://xml.org/sax/features/external-general-entities\", false);";
                String fixedCodeStr4 = fixedCodeStr1 + "\n\t" + fixedCodeStr2 + "\n\t" + fixedCodeStr3;
                this.insertContextBasedPatch(fixedCodeStr1, isFieldDeclaration);
                this.insertContextBasedPatch(fixedCodeStr2, isFieldDeclaration);
                this.insertContextBasedPatch(fixedCodeStr3, isFieldDeclaration);
                this.insertContextBasedPatch(fixedCodeStr4, isFieldDeclaration);
                return;
            }

            // TODO: Support for the wrapper, e.g., Digester from Apache Common Digester
        }
    }

    private ITree getDefinedVariableNode(ITree parent) {
        if (Checker.isAssignment(parent.getType())
                || Checker.isVariableDeclarationStatement(parent.getType())
                || Checker.isVariableDeclarationFragment(parent.getType())) {
            for (ITree child2 : parent.getChildren()) {
                if (Checker.isSimpleName(child2.getType()) || Checker.isFieldAccess(child2.getType())) {
                    return child2;
                }
            }
        }
        return null;
    }

    /**
     * Generate patch based on the location: inside/outside the method declaration
     *
     * @param patchStr
     * @param isFieldDeclaration
     */
    private void insertContextBasedPatch(String patchStr, boolean isFieldDeclaration) {
        if (isFieldDeclaration) {
            this.generatePatch(this.getSuspiciousCodeStr() + "\n\t"
                    + "static {\n\t\t"
                    + "try {\n\t\t\t"
                    + patchStr
                    + "\n\t\t} catch (Exception ex){}"
                    + "\n\t}");
        } else {
            this.generatePatch(this.getSuspiciousCodeStr() + "\n\t"
                    + "try {\n\t\t"
                    + patchStr
                    + "\n\t} catch (Exception ex){}");
        }
    }

    @Override
    public String getName() {
        return "Heuristic:" + super.getName();
    }
}
