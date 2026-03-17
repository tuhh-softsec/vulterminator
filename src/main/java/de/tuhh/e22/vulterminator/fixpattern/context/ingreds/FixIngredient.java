package de.tuhh.e22.vulterminator.fixpattern.context.ingreds;

public class FixIngredient {
    public double score = 0;

    public void increaseScore(double value) {
        score += value;
    }

    public double getScore() {
        return score;
    }
}
