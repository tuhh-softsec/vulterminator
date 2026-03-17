import argparse
from pathlib import Path

import torch
from transformers import RobertaTokenizer, RobertaConfig, RobertaModel

from model import Seq2Seq


class UniXcoderAPI:
    def __init__(self, model_name, saved_model_path=None):

        self.max_source_length = 512
        self.max_target_length = 128
        self.beam_size = 10

        self.tokenizer = RobertaTokenizer.from_pretrained(model_name)
        self.config = RobertaConfig.from_pretrained(model_name)
        self.config.is_decoder = True
        self.encoder = RobertaModel.from_pretrained(model_name, config=self.config)

        self.model = Seq2Seq(encoder=self.encoder, decoder=self.encoder, config=self.config,
                             beam_size=self.beam_size, max_length=self.max_target_length,
                             sos_id=self.tokenizer.convert_tokens_to_ids(["<mask0>", "<mask1>"])[0],
                             eos_id=self.tokenizer.sep_token_id)

        if saved_model_path:
            self.model.load_state_dict(torch.load(saved_model_path, map_location=torch.device('cpu')))

        self.tokenizer.add_tokens(["<mask0>"], special_tokens=True)
        self.tokenizer.add_tokens(["<mask1>"], special_tokens=True)

    def tokenize(self, source, padding=False):  # disable padding by default
        source_tokens = self.tokenizer.tokenize(source)[:self.max_source_length - 5]
        source_tokens = [self.tokenizer.cls_token, "<encoder-decoder>",
                         self.tokenizer.sep_token] + source_tokens + [self.tokenizer.sep_token]
        source_ids = self.tokenizer.convert_tokens_to_ids(source_tokens)
        if padding:
            padding_length = self.max_source_length - len(source_ids)
            source_ids += [self.tokenizer.pad_token_id] * padding_length
        return source_ids

    def decode(self, preds):
        p = []
        # convert ids to text
        for pred in preds:
            for pr in pred:
                t = pr.cpu().numpy()
                t = list(t)
                if 0 in t:
                    t = t[:t.index(0)]
                text = self.tokenizer.decode(t, clean_up_tokenization_spaces=False)
                p.append(text)
        return p

    def fill_mask(self, device, input_str):
        source_tokens = self.tokenize(input_str)
        source_ids = torch.tensor([source_tokens]).to(device)
        prediction_ids = self.model.generate(source_ids)
        prediction_tokens = self.decode(prediction_ids)

        for pt in prediction_tokens:
            if "<mask1>" not in pt:
                print("Fail to parse:", pt)
            else:
                parts = pt.split("<mask1>")
                parts = map(lambda x: x.strip(), parts)
                print("|VULTER|".join(parts))


def main(input_file_path):
    input_str = Path(input_file_path).read_text()

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    model = UniXcoderAPI(
        "microsoft/unixcoder-base",
        saved_model_path="../saved_models/model.bin")
    model.fill_mask(device, input_str)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(
        prog='multiple_mask_repair', description='Repair with multiple-mask template')
    parser.add_argument("-i", "--input_file", required=True)
    args = parser.parse_args()
    main(args.input_file)
