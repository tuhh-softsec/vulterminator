package de.tuhh.e22.vulterminator.fixpattern.vulterminator;

import de.tuhh.e22.vulterminator.fixpattern.tbar.AlterMethodInvocation;

import java.util.ArrayList;

public class AddMI_Permission extends AlterMethodInvocation {
    @Override
    public void generatePatches() {
        this.generateGenericPatch(this.getSuspiciousCodeTree(),
                "<mask0>;\n"
                        + this.getSuspiciousCodeStr(),
                new ArrayList<>()
        );
    }

    @Override
    public String getName() {
        return "Generic:" + super.getName();
    }
}
