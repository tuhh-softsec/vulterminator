package de.tuhh.e22.vulterminator.fixpattern;


import de.tuhh.e22.vulterminator.ast.ITree;
import de.tuhh.e22.vulterminator.fixpattern.context.Dictionary;
import de.tuhh.e22.vulterminator.patch.Patch;

import java.util.List;

/**
 * FixTemplate interface.
 *
 * @author kui.liu
 */
public interface IFixPattern {

    public void setSuspiciousCodeStr(String suspiciousCodeStr);

    public String getSuspiciousCodeStr();

    public void setSuspiciousCodeTree(ITree suspiciousCodeTree);

    public ITree getSuspiciousCodeTree();

    public void generatePatches();

    public List<Patch> getPatches();

    public String getSubSuspiciouCodeStr(int startPos, int endPos);

    public void setDictionary(Dictionary dic);
}
