import torch
from transformers import RobertaTokenizer, RobertaConfig, RobertaModel

from model import Seq2Seq

class TokenizerTester:
    def __init__(self, model_name):

        self.max_source_length = 350
        self.max_target_length = 128
        self.beam_size = 5

        self.tokenizer = RobertaTokenizer.from_pretrained(model_name)
        self.config = RobertaConfig.from_pretrained(model_name)
        self.config.is_decoder = True
        self.encoder = RobertaModel.from_pretrained(model_name, config=self.config)

        self.model = Seq2Seq(encoder=self.encoder, decoder=self.encoder, config=self.config,
                             beam_size=self.beam_size, max_length=self.max_target_length,
                             sos_id=self.tokenizer.convert_tokens_to_ids(["<mask0>"])[0],
                             eos_id=self.tokenizer.sep_token_id)

        self.tokenizer.add_tokens(["<mask0>", "<mask1>"], special_tokens=True)

    def tokenize(self, source, padding=False):  # disable padding by default
        source_tokens = self.tokenizer.tokenize(source)[:self.max_source_length - 5]
        source_tokens = ([self.tokenizer.cls_token, "<encoder-decoder>", self.tokenizer.sep_token]
                         + source_tokens
                         + [self.tokenizer.sep_token])

        print(source)
        print([x.replace('\u0120', '_') for x in source_tokens])
        source_ids = self.tokenizer.convert_tokens_to_ids(source_tokens)
        if padding:
            padding_length = self.max_source_length - len(source_ids)
            source_ids += [self.tokenizer.pad_token_id] * padding_length
        return source_ids

if __name__ == '__main__':
    model = TokenizerTester("microsoft/unixcoder-base")
    model.tokenize('@Deprecated public void setRejectRemoteInitiatedRenegotiation(boolean rejectRemoteInitiatedRenegotiation) { if (<mask0>) { throw new <mask1>("Renegotiation is not supported"); } }')
    model.tokenize('<mask_0>!rejectRemoteInitiatedRenegotiation<mask_1>UnsupportedOperationException')