import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import StratifiedKFold, cross_val_predict

def train_model(csv_path = "dataset.csv"):
    df = pd.read_csv(csv_path)
    df.replace([float("inf"),float("-inf")],pd.NA, inplace = True)
    df.dropna(inplace = True)
    df = df[~((df['label'].isin(['web','streaming'])) & (df['total_bytes'] < 5000))]

    X = df.drop(columns = ["label"])
    y = df["label"]

    print(f"Dataset: {len(df)} samples across classes: ")
    print(y.value_counts().to_string())
    print(f"\n Feature Count: {X.shape[1]} features")

    #evaluate using 5 fold cross validation
    rf = RandomForestClassifier(n_estimators = 100,class_weight = "balanced", random_state = 42)
    cv = StratifiedKFold(n_splits = 5, shuffle = True, random_state = 42)

    #out of fold predictions
    y_pred = cross_val_predict(rf,X,y,cv=cv)
    print("\n5 Fold Cross-Validation Results: ")
    print(classification_report(y,y_pred))

    print("Confusion matrix: ")
    labels = ["idle","web","streaming"]
    cm = confusion_matrix(y,y_pred,labels = labels)
    cm_df = pd.DataFrame(cm,index = labels,columns = labels)
    print(cm_df)

    #train the model on the full dataset
    rf.fit(X,y)

    model_filename = "traffic_classifier.pkl"
    joblib.dump(rf,model_filename)
    print(f"\nSaved final training model to '{model_filename}'")

if __name__ == "__main__":
    train_model()

