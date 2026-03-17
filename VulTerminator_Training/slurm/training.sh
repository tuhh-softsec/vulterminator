#!/bin/bash -l
#SBATCH --time 24:00:00
#SBATCH --ntasks 1
#SBATCH --cpus-per-task 16

#SBATCH --gres gpu:1
##SBATCH --gres gpu:a100:1

#SBATCH -o %j/log.out
#SBATCH -e %j/log.err

# initialize module system
. /etc/profile.d/module.sh

# Use working directory under $WORK for storing input and output (data only lives here for 2 months)
echo "Use working directory under $WORK for storing input and output (data only lives here for 2 months)"
WORKDIR=$WORK/Training-VulTerminator
OUTPUTDIR=$WORK/output/

# Create temporary working directory under $SCRATCH
echo "Create temporary working directory under $SCRATCH"
USERTEMP=$SCRATCH/$SLURM_JOBID
mkdir -p $USERTEMP

# Copy the input data to the working directory
echo "Copy data and python script"
cd $WORKDIR
cp -r `ls -A | grep -vE "cache|pipCache|.git"` $USERTEMP/

#echo "Copy the model"
#cp -r $WORKDIR/llms/llama3-8b-instruct $USERTEMP/

# Change to the temporary working directory
cd $USERTEMP
ls -la

# Set up the python environment
echo "Setup the environment"
python3.11 -m venv env
source env/bin/activate

# Run script
export HF_TOKEN=<your-huggingface-access-token>
export HF_HOME=$WORKDIR/cache
python3.11 -m pip install --cache-dir=$WORKDIR/pipCache --upgrade pip
python3.11 -m pip install --cache-dir=$WORKDIR/pipCache -r requirements.txt

echo "Run the evaluation script"
source $WORKDIR/slurm/ingredient_extraction.config
python3.11 unixcoder/run.py \
	--do_train \
	--do_eval \
	--model_name_or_path $TRAIN_MODEL_PATH \
	--train_filename $TRAIN_DATASET_PATH \
	--dev_filename $DEV_DATASET_PATH \
	--output_dir saved_models \
	--max_source_length $SOURCE_LENGTH \
	--max_target_length $TARGET_LENGTH \
	--beam_size $BEAM_SIZE \
	--train_batch_size $TRAIN_BATCH_SIZE \
	--eval_batch_size $EVAL_BATCH_SIZE \
	--learning_rate $LR \
	--gradient_accumulation_steps 1 \
	--num_train_epochs $EPOCHS


# copy back the output data
echo "Copy back the output data"
mkdir -p $OUTPUTDIR/$SLURM_JOBID
cp -r $USERTEMP/saved_models $OUTPUTDIR/$SLURM_JOBID

# clean up
rm -rf $USERTEMP

exit
