package de.tuhh.e22.vulterminator.fl;

import de.tuhh.e22.vulterminator.ast.ITree;

import java.io.File;

public class SuspiciousNode {

    public File javaBackup;
    public File classBackup;
    public File targetJavaFile;
    public File targetClassFile;
    public int startPos;
    public int endPos;
    public ITree suspCodeAstNode;
    public String suspCodeStr;
    public String suspiciousJavaFile;
    public int buggyLine;

    public SuspiciousNode(File javaBackup, File classBackup, File targetJavaFile, File targetClassFile, int startPos,
                          int endPos, ITree suspCodeAstNode, String suspCodeStr, String suspiciousJavaFile, int buggyLine) {
        this.javaBackup = javaBackup;
        this.classBackup = classBackup;
        this.targetJavaFile = targetJavaFile;
        this.targetClassFile = targetClassFile;
        this.startPos = startPos;
        this.endPos = endPos;
        this.suspCodeAstNode = suspCodeAstNode;
        this.suspCodeStr = suspCodeStr;
        this.suspiciousJavaFile = suspiciousJavaFile;
        this.buggyLine = buggyLine;
    }

    @Override
    public boolean equals(Object obj) {
        if (obj == null) return false;
        if (obj instanceof SuspiciousNode) {
            SuspiciousNode suspN = (SuspiciousNode) obj;
            if (startPos != suspN.startPos) return false;
            if (endPos != suspN.endPos) return false;
            if (suspiciousJavaFile.equals(suspN.suspiciousJavaFile)) return true;
        }
        return false;
    }
}
