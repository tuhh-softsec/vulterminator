package de.tuhh.e22.vulterminator.ast.generator;

import de.tuhh.e22.vulterminator.ast.visitor.AbstractJdtVisitor;
import de.tuhh.e22.vulterminator.ast.visitor.ExpJdtVisitor;

@Register(id = "java-jdt-exp")
public class ExpJdtTreeGenerator extends AbstractJdtTreeGenerator {
    @Override
    protected AbstractJdtVisitor createVisitor() {
        return new ExpJdtVisitor();
    }
}
