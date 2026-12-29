<?php

namespace dokuwiki\plugin\statistics;

class IpResolverException extends \Exception
{
    public $details;
    public bool $transient;

    public function __construct(
        $message,
        $details = null,
        $code = 0,
        ?\Throwable $previous = null,
        bool $transient = false
    ) {
        parent::__construct($message, $code, $previous);
        $this->details = $details;
        $this->transient = $transient;
    }
}
