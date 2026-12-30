<?php
// Only a fixed, inert local file. Never read a file name from caller input.
require __DIR__ . '/label.php';
echo json_encode(array_values(array_diff(get_included_files(), [__FILE__])), JSON_THROW_ON_ERROR);
