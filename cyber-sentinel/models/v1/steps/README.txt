Output saved after every training step (models/<version>/steps/)
step1_*_cleaned.csv                inf->NaN, duplicates dropped, rows without a label dropped
step2_train_split / validation     80/20 stratified split of the training data (+ analyst feedback x3 on the train side)
step3_feature_selection.json       encoders, train medians, the 15 features kept by Extra-Trees, importances
step3_X_*_preprocessed.csv         the numeric, scaled matrices the models actually see
step4_X_train_resampled.csv        after SMOTE (small classes up) + under-sampling (huge classes down); step4_class_counts.json
step5_xgboost_validation_probs.csv XGBoost class probabilities on the validation split
step5_threshold_calibration.json   the Youden-J curve and the chosen threat threshold
step6_isolation_forest_...json     benign-score percentiles used to normalise the anomaly score
step6b_rule_thresholds.json        the rule engine's thresholds (99th percentile of benign traffic)
step7_meta_before_evaluation.json  everything the detector needs (classes, features, thresholds)
test_xgboost / test_isolation_forest / test_rule_engine .json   each model tested ALONE on the test set
step8_test_metrics.json            accuracy / macro-F1 / per-class / confusion matrix on the test set
../preprocessor.joblib ../xgb_model.json ../iforest.joblib ../meta.json   the trained model (used for prediction)
../test_predictions.csv            model output for every test row
